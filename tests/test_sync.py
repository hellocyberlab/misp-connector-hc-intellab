import copy
from datetime import datetime, timedelta, timezone

import pytest

from connector.converter import DELETED_TAG, event_uuid
from connector.misp_writer import EventDefaults, MispWriter
from connector.settings import ConnectorSettings
from connector.state import ConnectorState
from connector.sync import Sync
from fake_misp import FakeMisp
from hc_intellab_client import DataApiPage

NOW = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)


def settings(**hc) -> ConnectorSettings:
    return ConnectorSettings.model_validate({
        "hc_intellab": {"api_url": "https://api.example/v1/data-api/abc", "export_key": "k", "page_size": 3, **hc},
        "misp": {"url": "https://misp.example", "key": "m"},
    })


class FakeClient:
    """Serves the fixture page in pages of `limit`, as the Data API does."""

    def __init__(self, objects):
        self.objects = objects
        self.deleted = []
        self.synced_at = NOW
        self.requests = []

    def read_page(self, *, limit, offset=0, updated_since=None):
        self.requests.append({"limit": limit, "offset": offset, "updated_since": updated_since})
        # Split the objects in pages; each object is on one page only
        chunk = self.objects[offset:offset + limit * 4]
        next_offset = offset + limit * 4
        sync = {"syncedAt": self.synced_at.isoformat(), "updatedSince": updated_since.isoformat() if updated_since else None}
        if updated_since and offset == 0:
            sync["deleted"] = self.deleted
        return DataApiPage.model_validate({
            "type": "bundle",
            "id": "bundle--1",
            "objects": [] if limit == 1 else chunk,
            "x_hc_pagination": {
                "total": len(self.objects), "limit": limit, "offset": offset,
                "nextOffset": next_offset if next_offset < len(self.objects) and limit != 1 else None,
            },
            "x_hc_sync": sync,
        })


def setup(page, **hc):
    misp = FakeMisp()
    client = FakeClient(copy.deepcopy(page["objects"]))
    clock = {"now": NOW}
    sync = Sync(settings(**hc), client, MispWriter(misp, EventDefaults()), now=lambda: clock["now"])
    return sync, client, misp, clock


def test_first_run_is_a_full_sync_across_pages(page):
    sync, client, misp, _ = setup(page)
    state = ConnectorState()

    result = sync.run(state)

    assert len(client.requests) > 1, "the fixture is read in several pages"
    assert result.created == 5 and not result.failed
    assert len(misp.events) == 5
    assert state.last_synced_at == NOW and state.last_full_sync_at == NOW
    assert len(state.events) == 5


def test_relationships_across_pages_are_resolved(page):
    sync, _, misp, _ = setup(page)
    sync.run(ConnectorState())
    actor = next(e for e in misp.events.values() if e["info"] == "Glass Harbor Operators")
    assert 'misp-galaxy:mitre-intrusion-set="Wizard Spider - G0102"' in [t["name"] for t in actor["Tag"]]
    assert "**Glass Harbor C2**: <https://misp.example/events/view/" in actor["EventReport"][0]["content"]


def test_incremental_sync_skips_unchanged_events(page):
    sync, client, misp, clock = setup(page)
    state = ConnectorState()
    sync.run(state)

    clock["now"] = NOW + timedelta(hours=1)
    client.synced_at = clock["now"]
    client.requests.clear()
    misp.calls.clear()

    result = sync.run(state)

    assert client.requests[0]["updated_since"] == NOW
    assert result.unchanged == 5 and misp.calls == []
    assert state.last_synced_at == clock["now"]
    assert state.last_full_sync_at == NOW


def test_full_sync_puts_back_what_was_changed_by_hand(page):
    sync, client, misp, clock = setup(page, full_sync_period="P1D")
    state = ConnectorState()
    sync.run(state)
    victim = next(iter(misp.events))
    del misp.events[victim]

    clock["now"] = NOW + timedelta(days=2)
    client.synced_at = clock["now"]
    result = sync.run(state)

    assert client.requests[-1]["updated_since"] is None
    # Every event was checked in MISP; only the missing one needed writing
    assert result.created == 1 and result.unchanged == 4
    assert sum(1 for call in misp.calls if call[0] == "add_event") == 6
    assert victim in misp.events
    assert state.last_full_sync_at == clock["now"]


@pytest.mark.parametrize("mode", ["tag", "delete"])
def test_deletions_from_an_incremental_sync(page, mode):
    sync, client, misp, clock = setup(page, deletions=mode)
    state = ConnectorState()
    sync.run(state)

    c2_id = next(o["id"] for o in page["objects"] if o.get("name") == "Glass Harbor C2")
    client.objects = [o for o in client.objects if o["id"] != c2_id]
    client.deleted = [{"id": "e-c2", "deletedAt": NOW.isoformat(), "stixId": c2_id}]
    clock["now"] = client.synced_at = NOW + timedelta(hours=1)

    result = sync.run(state)

    if mode == "tag":
        assert result.tagged_deleted == 1
        assert DELETED_TAG in misp.tags(event_uuid(c2_id))
    else:
        assert result.deleted == 1
        assert event_uuid(c2_id) not in misp.events
        assert c2_id not in state.events


def test_full_sync_asks_for_deletions_first(page):
    sync, client, misp, clock = setup(page, deletions="delete", full_sync_period="P1D")
    state = ConnectorState()
    sync.run(state)

    c2_id = next(o["id"] for o in page["objects"] if o.get("name") == "Glass Harbor C2")
    client.deleted = [{"id": "e-c2", "deletedAt": NOW.isoformat(), "stixId": c2_id}]
    client.objects = [o for o in client.objects if o["id"] != c2_id]
    clock["now"] = client.synced_at = NOW + timedelta(days=2)
    client.requests.clear()

    result = sync.run(state)

    assert client.requests[0] == {"limit": 1, "offset": 0, "updated_since": NOW}
    assert result.deleted == 1


def test_a_refused_event_does_not_stop_the_others_and_is_retried(page):
    sync, client, misp, clock = setup(page)
    state = ConnectorState()
    sync.run(state)

    # The C2 entity changes, and MISP refuses to add its new attribute
    for o in client.objects:
        if o.get("value") == "203.0.113.81":
            o["value"] = "203.0.113.99"
    misp.fail_on = {"add_attribute"}
    clock["now"] = client.synced_at = NOW + timedelta(hours=1)

    result = sync.run(state)

    assert len(result.failed) == 1
    assert state.last_synced_at == NOW, "the checkpoint stays so the change is read again"

    misp.fail_on = set()
    clock["now"] = client.synced_at = NOW + timedelta(hours=2)
    result = sync.run(state)
    assert result.updated == 1 and not result.failed
    assert state.last_synced_at == clock["now"]
