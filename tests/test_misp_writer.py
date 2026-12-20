import copy

from connector.converter import DELETED_TAG, EventOptions, build_events
from connector.misp_writer import EventDefaults, MispWriter, is_connector_attribute
from fake_misp import FakeMisp


def actor_and_c2(page):
    events = {event.info: event for event in build_events(page["objects"], EventOptions())}
    return events["Glass Harbor Operators"], events["Glass Harbor C2"]


def test_creates_the_event_with_attributes_tags_and_report(page):
    misp = FakeMisp()
    actor, _ = actor_and_c2(page)

    assert MispWriter(misp, EventDefaults(distribution=1, analysis=2)).write(actor) == "created"

    event = misp.events[actor.uuid]
    assert event["info"] == "Glass Harbor Operators"
    assert event["date"] == "2026-12-01"
    assert (event["distribution"], event["analysis"], event["threat_level_id"]) == (1, 2, 4)
    assert misp.live_values(actor.uuid) == ["GH-Ops", "Harbor Team"]
    assert misp.tags(actor.uuid) == actor.tags
    assert event["EventReport"][0]["content"] == actor.report.content
    assert all(a["distribution"] == 5 for a in event["Attribute"])
    assert not event["published"]


def test_publishes_when_asked(page):
    misp = FakeMisp()
    _, c2 = actor_and_c2(page)
    MispWriter(misp, EventDefaults(publish=True)).write(c2)
    assert misp.events[c2.uuid]["published"]


def test_writing_again_changes_nothing(page):
    misp = FakeMisp()
    actor, _ = actor_and_c2(page)
    writer = MispWriter(misp, EventDefaults())
    writer.write(actor)
    misp.calls.clear()

    assert writer.write(actor, previous_tags=actor.tags) == "unchanged"
    assert misp.calls == []


def test_update_writes_only_the_differences_and_keeps_analyst_work(page):
    misp = FakeMisp()
    _, c2 = actor_and_c2(page)
    writer = MispWriter(misp, EventDefaults())
    writer.write(c2)

    # An analyst adds an attribute and a tag in MISP
    misp.events[c2.uuid]["Attribute"].append({"uuid": "analyst-attr", "type": "ip-dst", "value": "192.0.2.1"})
    misp.events[c2.uuid]["Tag"].append({"name": "analyst:reviewed"})

    # In HC IntelLab, one IP is replaced and the collection changes
    objects = copy.deepcopy(page["objects"])
    next(o for o in objects if o.get("value") == "203.0.113.81")["value"] = "203.0.113.99"
    for o in objects:
        if o.get("name") == "Glass Harbor C2":
            o["x_hc_collection"]["name"] = "Archive"
    new_c2 = next(e for e in build_events(objects, EventOptions()) if e.info == "Glass Harbor C2")
    misp.calls.clear()

    assert writer.write(new_c2, previous_tags=c2.tags) == "updated"
    assert misp.live_values(c2.uuid) == ["203.0.113.80", "c2.glass-harbor.example", "192.0.2.1", "203.0.113.99"]
    assert 'hc-intellab:collection="Archive"' in misp.tags(c2.uuid)
    assert 'hc-intellab:collection="Glass Harbor"' not in misp.tags(c2.uuid)
    assert "analyst:reviewed" in misp.tags(c2.uuid)
    assert [call[0] for call in misp.calls] == ["add_attribute", "delete_attribute", "add_tag", "remove_tag"]


def test_report_and_title_updates(page):
    misp = FakeMisp()
    actor, _ = actor_and_c2(page)
    writer = MispWriter(misp, EventDefaults())
    writer.write(actor)

    objects = copy.deepcopy(page["objects"])
    for o in objects:
        if o.get("name") == "Glass Harbor Operators":
            o["name"] = "Glass Harbor Crew"
            o["description"] = "Renamed after new reporting."
    renamed = next(e for e in build_events(objects, EventOptions()) if e.info == "Glass Harbor Crew")

    assert writer.write(renamed, previous_tags=actor.tags) == "updated"
    event = misp.events[actor.uuid]
    assert event["info"] == "Glass Harbor Crew"
    assert "Renamed after new reporting." in event["EventReport"][0]["content"]
    assert len(event["EventReport"]) == 1


def test_event_deleted_by_hand_in_misp_is_created_again(page):
    misp = FakeMisp()
    _, c2 = actor_and_c2(page)
    writer = MispWriter(misp, EventDefaults())
    writer.write(c2)
    del misp.events[c2.uuid]
    assert writer.write(c2, previous_tags=c2.tags) == "created"


def test_deletions(page):
    misp = FakeMisp()
    _, c2 = actor_and_c2(page)
    writer = MispWriter(misp, EventDefaults(publish=True))
    writer.write(c2)

    assert writer.handle_deleted(c2.uuid, "ignore") is None
    assert writer.handle_deleted(c2.uuid, "tag") == "tagged"
    assert DELETED_TAG in misp.tags(c2.uuid) and not misp.events[c2.uuid]["published"]
    assert writer.handle_deleted(c2.uuid, "tag") is None

    # Back in HC IntelLab: the tag goes
    writer.write(c2, previous_tags=c2.tags)
    assert DELETED_TAG not in misp.tags(c2.uuid)

    assert writer.handle_deleted(c2.uuid, "delete") == "deleted"
    assert c2.uuid not in misp.events
    assert writer.handle_deleted(c2.uuid, "delete") is None


def test_connector_attributes_are_recognised_by_their_uuid(page):
    _, c2 = actor_and_c2(page)
    attribute = c2.attributes[0]
    ours = {"uuid": attribute.uuid, "type": attribute.type, "value": attribute.value}
    assert is_connector_attribute(c2.uuid, ours)
    assert not is_connector_attribute(c2.uuid, {**ours, "uuid": "something-else"})


def test_a_value_that_comes_back_is_restored_not_added_again(page):
    misp = FakeMisp()
    _, c2 = actor_and_c2(page)
    writer = MispWriter(misp, EventDefaults())
    writer.write(c2)

    without = copy.deepcopy(c2)
    without.attributes = [a for a in c2.attributes if a.value != "203.0.113.81"]
    writer.write(without, previous_tags=c2.tags)
    assert "203.0.113.81" not in misp.live_values(c2.uuid)

    misp.calls.clear()
    assert writer.write(c2, previous_tags=c2.tags) == "updated"
    assert [call[0] for call in misp.calls] == ["restore_attribute"]
    assert "203.0.113.81" in misp.live_values(c2.uuid)
