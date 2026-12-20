import copy

from connector.converter import EventOptions, build_events, event_uuid, galaxy_tag

ACTOR = "Glass Harbor Operators"


def by_info(events):
    return {event.info: event for event in events}


def test_one_event_per_entity_and_attack_records_are_not_events(page):
    events = by_info(build_events(page["objects"], EventOptions()))
    assert set(events) == {
        ACTOR,
        "Glass Harbor C2",
        "HarborLoader",
        "Extortion hotline",
        "Glass Harbor phishing senders",
    }


def test_values_become_typed_attributes(page):
    events = by_info(build_events(page["objects"], EventOptions()))

    c2 = [(a.type, a.value, a.category, a.to_ids) for a in events["Glass Harbor C2"].attributes]
    assert c2 == [
        ("ip-dst", "203.0.113.80", "Network activity", True),
        ("ip-dst", "203.0.113.81", "Network activity", True),
        ("domain", "c2.glass-harbor.example", "Network activity", True),
    ]
    assert [(a.type, a.value) for a in events["HarborLoader"].attributes] == [
        ("md5", "d41d8cd98f00b204e9800998ecf8427e"),
        ("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ]
    assert [(a.type, a.to_ids) for a in events["Extortion hotline"].attributes] == [("phone-number", False)]
    assert [a.type for a in events["Glass Harbor phishing senders"].attributes] == ["email-src", "url"]
    assert [(a.type, a.value) for a in events[ACTOR].attributes] == [("text", "GH-Ops"), ("text", "Harbor Team")]


def test_to_ids_can_be_turned_off(page):
    events = build_events(page["objects"], EventOptions(to_ids=False))
    assert not any(attribute.to_ids for event in events for attribute in event.attributes)


def test_tags_carry_tlp_type_collection_and_attack_galaxies(page):
    actor = by_info(build_events(page["objects"], EventOptions(tlp_level="green", extra_tags=["source:hc"])))[ACTOR]
    assert actor.tags == [
        "tlp:green",
        'hc-intellab:entity-type="adversary"',
        'hc-intellab:collection="Glass Harbor"',
        "source:hc",
        'misp-galaxy:mitre-intrusion-set="Wizard Spider - G0102"',
        'misp-galaxy:mitre-malware="Cobalt Strike - S0154"',
        'misp-galaxy:mitre-attack-pattern="Spearphishing Attachment - T1566.001"',
        # Tagged on an analyst note
        'misp-galaxy:mitre-attack-pattern="Web Protocols - T1071.001"',
    ]


def test_report_has_description_related_entities_and_notes(page):
    actor = by_info(build_events(page["objects"], EventOptions(misp_url="https://misp.example/")))[ACTOR]
    content = actor.report.content
    c2_uuid = event_uuid(next(o["id"] for o in page["objects"] if o.get("name") == "Glass Harbor C2"))

    assert "Financially motivated actor" in content
    assert f"- **Glass Harbor C2**: <https://misp.example/events/view/{c2_uuid}>" in content
    assert "](" not in content, "MISP 3 shows Markdown links as raw text"
    assert "1 more not shared by this Data API" in content
    assert "> The operators deployed HarborLoader via spearphishing." in content
    assert "Source: Glass Harbor report, <https://blog.example/glass-harbor>" in content
    assert "Techniques: Web Protocols (T1071.001)" in content


def test_no_report_without_description_notes_or_links(page):
    c2 = by_info(build_events(page["objects"], EventOptions()))["Glass Harbor C2"]
    assert c2.report is None


def test_uuids_and_fingerprints_are_stable(page):
    first = build_events(page["objects"], EventOptions())
    second = build_events(list(reversed(copy.deepcopy(page["objects"]))), EventOptions())
    assert sorted((e.uuid, e.fingerprint()) for e in first) == sorted((e.uuid, e.fingerprint()) for e in second)


def test_fingerprint_changes_with_the_entity(page):
    objects = copy.deepcopy(page["objects"])
    before = by_info(build_events(objects, EventOptions()))["Glass Harbor C2"].fingerprint()
    next(o for o in objects if o.get("value") == "203.0.113.81")["value"] = "203.0.113.99"
    after = by_info(build_events(objects, EventOptions()))["Glass Harbor C2"].fingerprint()
    assert before != after


def test_linked_entity_outside_the_sync_uses_a_known_name(page):
    actor_only = [o for o in page["objects"] if o.get("name") != "Glass Harbor C2"]
    c2_id = next(o["id"] for o in page["objects"] if o.get("name") == "Glass Harbor C2")
    actor = by_info(build_events(actor_only, EventOptions(), known_names={c2_id: "Glass Harbor C2"}))[ACTOR]
    assert "**Glass Harbor C2**" in actor.report.content


def test_galaxy_tag_without_attack_id_is_a_plain_tag():
    assert galaxy_tag({"type": "intrusion-set", "name": "Velvet Lantern"}) == 'hc-intellab:threat-actor="Velvet Lantern"'
    assert galaxy_tag({"type": "attack-pattern", "name": "Phishing", "x_mitre_id": "T1566"}) == (
        'misp-galaxy:mitre-attack-pattern="Phishing - T1566"'
    )


def test_hashes_in_other_values_get_their_type():
    entity = {
        "type": "malware", "id": "malware--1", "name": "X", "x_hc_entity_type": "malware",
        "x_hc_value_type": "hash", "x_hc_values": ["a" * 40, "not-a-hash"],
    }
    (event,) = build_events([entity], EventOptions())
    assert [(a.type, a.value) for a in event.attributes] == [("sha1", "a" * 40), ("text", "not-a-hash")]
