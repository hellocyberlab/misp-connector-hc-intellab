"""One sync from HC IntelLab to MISP.

- The first run, and then one run every `full_sync_period`, reads every entity
  and checks every event, so an event deleted or changed by hand in MISP is put
  back.
- The other runs pass the `syncedAt` of the last sync as `updatedSince`, so only
  what changed is read, and an entity whose event would be the same as last
  time is skipped. The first page of such a run also lists the entities deleted
  since then, handled as the `deletions` setting says.
- A full sync after an earlier sync first asks for the deletions since that
  sync, with a one-entity request, so no deletion is missed.

The checkpoint is saved only when every page was read, so an interrupted sync
is done again next time. Writing is idempotent: event and attribute UUIDs come
from HC IntelLab's STIX ids. An event MISP refuses is logged and retried on the
next run, and does not stop the others.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from connector.converter import EventOptions, build_events, event_uuid
from connector.misp_writer import MispWriter, WriteResult
from connector.settings import ConnectorSettings
from connector.state import ConnectorState, EventRecord
from hc_intellab_client import DeletedEntity, HcIntellabClient

logger = logging.getLogger(__name__)


class Sync:
    def __init__(
        self,
        settings: ConnectorSettings,
        client: HcIntellabClient,
        writer: MispWriter,
        now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self.settings = settings
        self.client = client
        self.writer = writer
        self.now = now
        misp = settings.misp
        self.options = EventOptions(
            tlp_level=misp.tlp_level,
            extra_tags=misp.extra_tags,
            to_ids=misp.to_ids,
            event_info_prefix=misp.event_info_prefix,
            misp_url=str(misp.url),
        )

    def is_full_sync_due(self, state: ConnectorState) -> bool:
        if state.last_synced_at is None or state.last_full_sync_at is None:
            return True
        return self.now() - state.last_full_sync_at >= self.settings.hc_intellab.full_sync_period

    def read_all(self, state: ConnectorState, full_sync: bool) -> tuple[list[dict[str, Any]], list[DeletedEntity], datetime | None]:
        """Every STIX object and deletion of this sync, and its `syncedAt`."""
        config = self.settings.hc_intellab
        updated_since = None if full_sync else state.last_synced_at
        objects: list[dict[str, Any]] = []
        deleted: list[DeletedEntity] = []
        synced_at: datetime | None = None

        if full_sync and state.last_synced_at is not None and config.deletions != "ignore":
            # A full listing reports no deletions: ask for those since the last sync first
            page = self.client.read_page(limit=1, offset=0, updated_since=state.last_synced_at)
            deleted.extend(page.sync.deleted)

        offset = 0
        while True:
            page = self.client.read_page(limit=config.page_size, offset=offset, updated_since=updated_since)
            if synced_at is None:
                synced_at = page.sync.synced_at
                deleted.extend(page.sync.deleted)
            objects.extend(page.objects)
            logger.debug("Read page", extra={"offset": offset, "objects": len(page.objects)})
            if page.pagination.next_offset is None:
                break
            offset = page.pagination.next_offset

        return objects, deleted, synced_at

    def run(self, state: ConnectorState) -> WriteResult:
        """Do one sync and update `state`. The caller saves it."""
        full_sync = self.is_full_sync_due(state)
        logger.info(
            "Reading entities from HC IntelLab (%s)",
            "full sync" if full_sync else f"changes since {state.last_synced_at.isoformat()}",
        )
        objects, deleted, synced_at = self.read_all(state, full_sync)

        known_names = {stix_id: record.info for stix_id, record in state.events.items() if record.info}
        events = build_events(objects, self.options, known_names)
        result = WriteResult()

        for spec in events:
            fingerprint = spec.fingerprint()
            record = state.events.get(spec.stix_id)
            if not full_sync and record and record.fingerprint == fingerprint:
                result.unchanged += 1
                continue
            try:
                outcome = self.writer.write(spec, previous_tags=record.tags if record else None)
            except Exception as error:  # noqa: BLE001 - one event must not stop the sync
                logger.error("MISP refused the event of %s: %s", spec.info, error)
                result.failed.append(spec.stix_id)
                continue
            setattr(result, outcome, getattr(result, outcome) + 1)
            state.events[spec.stix_id] = EventRecord(fingerprint=fingerprint, tags=spec.tags, info=spec.info)

        mode = self.settings.hc_intellab.deletions
        for entity in {item.stix_id: item for item in deleted}.values():
            try:
                outcome = self.writer.handle_deleted(event_uuid(entity.stix_id), mode)
            except Exception as error:  # noqa: BLE001
                logger.error("Could not apply the deletion of %s in MISP: %s", entity.stix_id, error)
                result.failed.append(entity.stix_id)
                continue
            if outcome == "deleted":
                result.deleted += 1
                state.events.pop(entity.stix_id, None)
            elif outcome == "tagged":
                result.tagged_deleted += 1

        # A failed event is written again next time: the checkpoint is not moved for
        # it, by forgetting its fingerprint, and the next full sync retries it too.
        for stix_id in result.failed:
            if stix_id in state.events:
                state.events[stix_id].fingerprint = ""

        if synced_at is not None:
            if result.failed and not full_sync:
                # Keep reading from the same point so the failed entities come back
                logger.warning("%d events failed; they will be retried next run", len(result.failed))
            else:
                state.last_synced_at = synced_at
            if full_sync and not result.failed:
                state.last_full_sync_at = synced_at

        logger.info(
            "Sync completed: %d created, %d updated, %d unchanged, %d deleted, %d marked deleted, %d failed",
            result.created, result.updated, result.unchanged, result.deleted, result.tagged_deleted, len(result.failed),
        )
        return result
