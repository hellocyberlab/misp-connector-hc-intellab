"""Writes events to MISP and keeps them in step with HC IntelLab.

Each event is found by its UUID, which comes from the entity's STIX id. Then:

- If it doesn't exist, it is created with its attributes, tags and report.
- If it exists, only the differences are written: missing attributes are
  added, the connector's attributes that are no longer wanted are deleted, the
  connector's tags that are no longer wanted are removed, and the report is
  updated.

What analysts add in MISP stays: an attribute is the connector's only if its
UUID is the one the connector derives from its type and value, and a tag is
removed only if the connector added it in an earlier sync.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Protocol

from connector.converter import DELETED_TAG, AttributeSpec, EventSpec, _child_uuid

logger = logging.getLogger(__name__)


class _HideNotFound(logging.Filter):
    """PyMISP logs a 404 as an error; for a lookup it only means the event is new."""

    def filter(self, record: logging.LogRecord) -> bool:
        return "(404)" not in record.getMessage() and "(403)" not in record.getMessage()

INHERIT_DISTRIBUTION = 5


class MispApi(Protocol):
    """The MISP calls the writer needs. `PyMispApi` implements them with PyMISP."""

    def get_event(self, event_uuid: str) -> dict[str, Any] | None: ...
    def add_event(self, event: dict[str, Any]) -> None: ...
    def update_event_metadata(self, event_uuid: str, changes: dict[str, Any]) -> None: ...
    def delete_event(self, event_uuid: str) -> None: ...
    def add_attribute(self, event_uuid: str, attribute: dict[str, Any]) -> None: ...
    def delete_attribute(self, attribute_uuid: str) -> None: ...
    def restore_attribute(self, attribute_id: str) -> None: ...
    def add_tag(self, entity_uuid: str, tag: str) -> None: ...
    def remove_tag(self, entity_uuid: str, tag: str) -> None: ...
    def add_report(self, event_uuid: str, report: dict[str, Any]) -> None: ...
    def update_report(self, report: dict[str, Any]) -> None: ...
    def publish(self, event_uuid: str) -> None: ...
    def unpublish(self, event_uuid: str) -> None: ...


class MispError(Exception):
    """MISP refused a request."""


@dataclass
class EventDefaults:
    """Fields every new event gets."""

    distribution: int = 0
    sharing_group_id: int | None = None
    threat_level_id: int = 4
    analysis: int = 1
    publish: bool = False


@dataclass
class WriteResult:
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    deleted: int = 0
    tagged_deleted: int = 0
    failed: list[str] = field(default_factory=list)


def is_connector_attribute(event_uuid: str, attribute: dict[str, Any]) -> bool:
    """Whether the connector created this attribute, rather than an analyst."""
    expected = _child_uuid(event_uuid, f"attribute|{attribute.get('type')}|{attribute.get('value')}")
    return attribute.get("uuid") == expected


def _attribute_payload(attribute: AttributeSpec) -> dict[str, Any]:
    return {
        "uuid": attribute.uuid,
        "type": attribute.type,
        "value": attribute.value,
        "category": attribute.category,
        "to_ids": attribute.to_ids,
        "distribution": INHERIT_DISTRIBUTION,
        "comment": "HC IntelLab",
    }


class MispWriter:
    """Creates, updates and deletes the events of HC IntelLab entities."""

    def __init__(self, api: MispApi, defaults: EventDefaults) -> None:
        self.api = api
        self.defaults = defaults

    def write(self, spec: EventSpec, previous_tags: list[str] | None = None) -> str:
        """Make the MISP event match `spec`.

        Args:
            spec: What the event should be.
            previous_tags: The tags the connector added in the last sync, so that
                those no longer wanted can be removed. Other tags are kept.

        Returns:
            `created`, `updated` or `unchanged`.
        """
        existing = self.api.get_event(spec.uuid)
        if existing is None:
            self._create(spec)
            return "created"

        changed = self._update(spec, existing, previous_tags or [])
        if changed and self.defaults.publish:
            self.api.publish(spec.uuid)
        return "updated" if changed else "unchanged"

    def _create(self, spec: EventSpec) -> None:
        event: dict[str, Any] = {
            "uuid": spec.uuid,
            "info": spec.info,
            "distribution": self.defaults.distribution,
            "threat_level_id": self.defaults.threat_level_id,
            "analysis": self.defaults.analysis,
            "Attribute": [_attribute_payload(attribute) for attribute in spec.attributes],
            "Tag": [{"name": tag} for tag in spec.tags],
        }
        if spec.date:
            event["date"] = spec.date
        if self.defaults.distribution == 4 and self.defaults.sharing_group_id:
            event["sharing_group_id"] = self.defaults.sharing_group_id

        self.api.add_event(event)
        if spec.report:
            self.api.add_report(spec.uuid, self._report_payload(spec))
        if self.defaults.publish:
            self.api.publish(spec.uuid)

    def _report_payload(self, spec: EventSpec) -> dict[str, Any]:
        assert spec.report is not None
        return {
            "uuid": spec.report.uuid,
            "name": spec.report.name,
            "content": spec.report.content,
            "distribution": INHERIT_DISTRIBUTION,
        }

    def _update(self, spec: EventSpec, existing: dict[str, Any], previous_tags: list[str]) -> bool:
        changed = False

        metadata = {}
        if existing.get("info") != spec.info:
            metadata["info"] = spec.info
        if spec.date and existing.get("date") != spec.date:
            metadata["date"] = spec.date
        if metadata:
            self.api.update_event_metadata(spec.uuid, metadata)
            changed = True

        # Attributes: add what is missing, delete the connector's that are no longer wanted.
        # MISP keeps deleted attributes and their UUIDs: a value that comes back is restored.
        attributes = existing.get("Attribute", []) or []
        live = [a for a in attributes if not _is_deleted(a)]
        live_uuids = {attribute.get("uuid") for attribute in live}
        deleted_ids = {a.get("uuid"): a.get("id") for a in attributes if _is_deleted(a)}
        wanted = {attribute.uuid for attribute in spec.attributes}

        for attribute in spec.attributes:
            if attribute.uuid in live_uuids:
                continue
            if attribute.uuid in deleted_ids:
                self.api.restore_attribute(str(deleted_ids[attribute.uuid]))
            else:
                self.api.add_attribute(spec.uuid, _attribute_payload(attribute))
            changed = True

        for attribute in live:
            if attribute.get("uuid") not in wanted and is_connector_attribute(spec.uuid, attribute):
                self.api.delete_attribute(attribute["uuid"])
                changed = True

        # Tags: add what is missing, remove the connector's that are no longer wanted
        current_tags = {tag.get("name") for tag in existing.get("Tag", []) or []}
        for tag in spec.tags:
            if tag not in current_tags:
                self.api.add_tag(spec.uuid, tag)
                changed = True
        for tag in previous_tags:
            if tag not in spec.tags and tag in current_tags:
                self.api.remove_tag(spec.uuid, tag)
                changed = True
        if DELETED_TAG in current_tags:
            # The entity is back in HC IntelLab
            self.api.remove_tag(spec.uuid, DELETED_TAG)
            changed = True

        # Report
        reports = {r.get("uuid"): r for r in existing.get("EventReport", []) or [] if not _is_deleted(r)}
        if spec.report:
            current = reports.get(spec.report.uuid)
            if current is None:
                self.api.add_report(spec.uuid, self._report_payload(spec))
                changed = True
            elif current.get("content") != spec.report.content or current.get("name") != spec.report.name:
                self.api.update_report({**self._report_payload(spec), "id": current.get("id")})
                changed = True

        return changed

    def handle_deleted(self, event_uuid: str, mode: str) -> str | None:
        """Apply a deletion in HC IntelLab to its MISP event.

        Returns `deleted`, `tagged`, or None when there was nothing to do.
        """
        if mode == "ignore":
            return None
        existing = self.api.get_event(event_uuid)
        if existing is None:
            return None

        if mode == "delete":
            self.api.delete_event(event_uuid)
            return "deleted"

        tags = {tag.get("name") for tag in existing.get("Tag", []) or []}
        if DELETED_TAG in tags:
            return None
        self.api.add_tag(event_uuid, DELETED_TAG)
        if existing.get("published"):
            self.api.unpublish(event_uuid)
        return "tagged"


def _is_deleted(item: dict[str, Any]) -> bool:
    return str(item.get("deleted", False)).lower() in ("true", "1")


class PyMispApi:
    """`MispApi` with PyMISP."""

    def __init__(self, url: str, key: str, *, verify_ssl: bool = True, timeout: int = 60) -> None:
        from pymisp import PyMISP

        self.misp = PyMISP(url, key, ssl=verify_ssl, timeout=timeout, tool="misp-connector-hc-intellab")

    @staticmethod
    def _check(response: Any, what: str) -> Any:
        if isinstance(response, dict) and response.get("errors"):
            raise MispError(f"{what}: {response['errors']}")
        return response

    def get_event(self, event_uuid: str) -> dict[str, Any] | None:
        pymisp_logger = logging.getLogger("pymisp")
        hide = _HideNotFound()
        pymisp_logger.addFilter(hide)
        try:
            # With deleted attributes: their UUIDs are taken, so a value that comes back is restored
            response = self.misp.get_event(event_uuid, deleted=True, no_sightings=True)
        finally:
            pymisp_logger.removeFilter(hide)
        if isinstance(response, dict) and response.get("errors"):
            status = response["errors"][0] if isinstance(response["errors"], (list, tuple)) else None
            if status in (403, 404):
                # MISP answers 404, or 403 for an event the user can't see
                return None
            raise MispError(f"Reading event {event_uuid}: {response['errors']}")
        return response.get("Event", response)

    def add_event(self, event: dict[str, Any]) -> None:
        from pymisp import MISPEvent

        misp_event = MISPEvent()
        misp_event.from_dict(**event)
        self._check(self.misp.add_event(misp_event), f"Creating event {event['uuid']}")

    def update_event_metadata(self, event_uuid: str, changes: dict[str, Any]) -> None:
        from pymisp import MISPEvent

        event = MISPEvent()
        event.from_dict(uuid=event_uuid, **changes)
        self._check(self.misp.update_event(event, event_id=event_uuid, metadata=True), f"Updating event {event_uuid}")

    def delete_event(self, event_uuid: str) -> None:
        self._check(self.misp.delete_event(event_uuid), f"Deleting event {event_uuid}")

    def add_attribute(self, event_uuid: str, attribute: dict[str, Any]) -> None:
        from pymisp import MISPAttribute

        misp_attribute = MISPAttribute()
        misp_attribute.from_dict(**attribute)
        self._check(self.misp.add_attribute(event_uuid, misp_attribute), f"Adding {attribute['value']} to {event_uuid}")

    def delete_attribute(self, attribute_uuid: str) -> None:
        self._check(self.misp.delete_attribute(attribute_uuid), f"Deleting attribute {attribute_uuid}")

    def restore_attribute(self, attribute_id: str) -> None:
        # MISP restores by numeric id only
        self._check(self.misp.restore_attribute(attribute_id), f"Restoring attribute {attribute_id}")

    def add_tag(self, entity_uuid: str, tag: str) -> None:
        self._check(self.misp.tag(entity_uuid, tag), f"Tagging {entity_uuid} with {tag}")

    def remove_tag(self, entity_uuid: str, tag: str) -> None:
        self._check(self.misp.untag(entity_uuid, tag), f"Removing {tag} from {entity_uuid}")

    def add_report(self, event_uuid: str, report: dict[str, Any]) -> None:
        from pymisp import MISPEventReport

        misp_report = MISPEventReport()
        misp_report.from_dict(**report)
        self._check(self.misp.add_event_report(event_uuid, misp_report), f"Adding the report of {event_uuid}")

    def update_report(self, report: dict[str, Any]) -> None:
        from pymisp import MISPEventReport

        misp_report = MISPEventReport()
        misp_report.from_dict(**report)
        self._check(self.misp.update_event_report(misp_report, event_report_id=report.get("id")), "Updating a report")

    def publish(self, event_uuid: str) -> None:
        self._check(self.misp.publish(event_uuid), f"Publishing {event_uuid}")

    def unpublish(self, event_uuid: str) -> None:
        self._check(self.misp.unpublish(event_uuid), f"Unpublishing {event_uuid}")
