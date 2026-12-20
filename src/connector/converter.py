"""Turns the STIX objects of an HC IntelLab Data API into MISP events.

One HC IntelLab entity becomes one MISP event:

| HC IntelLab (STIX from the Data API)           | MISP                                          |
|------------------------------------------------|-----------------------------------------------|
| Entity (threat-actor, malware, tool, identity, | Event: info = name, date = created            |
| infrastructure)                                |                                               |
| Its IPs, domains, URLs, emails, file hashes    | Attributes (ip-dst, domain, url, email-src,   |
|                                                | md5/sha1/sha256/sha512), IDS flag on          |
| Its other values (phone numbers, free text)    | Attributes (phone-number, text)               |
| Entity type, collection                        | Tags hc-intellab:entity-type, :collection     |
| Linked ATT&CK groups, software, techniques     | Galaxy tags (misp-galaxy:mitre-intrusion-set, |
| (and techniques tagged on notes)               | mitre-malware, mitre-tool, mitre-attack-      |
|                                                | pattern), so MISP attaches its ATT&CK clusters |
| Description, analyst notes, related entities   | An event report (Markdown)                    |

Every UUID is derived from the entity's STIX id, which HC IntelLab keeps the same
in every export, so a sync updates the same event instead of creating another.
Pure functions, no I/O.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any

# Our namespace for the UUIDs of events, attributes and reports
NAMESPACE = uuid.UUID("3c8f6a1e-5b2d-5f4e-9a7c-1d0b8e6f2a94")

ENTITY_TYPES = {"threat-actor", "identity", "malware", "tool", "infrastructure"}
OBSERVABLE_TYPES = {"ipv4-addr", "ipv6-addr", "domain-name", "url", "email-addr", "file"}

ENTITY_TYPE_LABELS = {
    "threat-actor": "adversary",
    "identity": "identity",
    "malware": "malware",
    "tool": "tool",
    "infrastructure": "asset",
}

HASH_TYPES = {"MD5": "md5", "SHA-1": "sha1", "SHA1": "sha1", "SHA-256": "sha256", "SHA256": "sha256", "SHA-512": "sha512", "SHA512": "sha512"}
HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}

# MISP attribute type -> (category, whether it is an indicator)
ATTRIBUTE_KINDS = {
    "ip-dst": ("Network activity", True),
    "domain": ("Network activity", True),
    "url": ("Network activity", True),
    "email-src": ("Payload delivery", True),
    "md5": ("Payload delivery", True),
    "sha1": ("Payload delivery", True),
    "sha256": ("Payload delivery", True),
    "sha512": ("Payload delivery", True),
    "phone-number": ("Other", False),
    "text": ("Other", False),
}

DELETED_TAG = "hc-intellab:deleted"


@dataclass
class AttributeSpec:
    uuid: str
    type: str
    value: str
    category: str
    to_ids: bool


@dataclass
class ReportSpec:
    uuid: str
    name: str
    content: str


@dataclass
class EventSpec:
    """The MISP event one entity should be."""

    stix_id: str
    uuid: str
    info: str
    date: str | None
    attributes: list[AttributeSpec] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    report: ReportSpec | None = None

    def fingerprint(self) -> str:
        """Changes whenever anything the event should contain changes.

        Order doesn't count: MISP keeps no order for attributes and tags, and the
        Data API may list the same relationships in another order.
        """
        data = asdict(self)
        data["attributes"] = sorted(data["attributes"], key=lambda attribute: attribute["uuid"])
        data["tags"] = sorted(data["tags"])
        payload = json.dumps(data, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class EventOptions:
    """Settings that shape every event."""

    tlp_level: str = "amber"
    extra_tags: list[str] = field(default_factory=list)
    to_ids: bool = True
    event_info_prefix: str = ""
    # Base URL of MISP, for links between events in reports
    misp_url: str = ""


def event_uuid(stix_id: str) -> str:
    """The MISP event UUID of an entity, the same in every sync."""
    return str(uuid.uuid5(NAMESPACE, stix_id))


def _child_uuid(parent: str, name: str) -> str:
    return str(uuid.uuid5(uuid.UUID(parent), name))


def _tag_value(value: str) -> str:
    return str(value).replace('"', "'").strip()


def _mitre_id(stix_object: dict[str, Any]) -> str | None:
    if stix_object.get("x_mitre_id"):
        return stix_object["x_mitre_id"]
    for reference in stix_object.get("external_references", []) or []:
        if str(reference.get("source_name", "")).startswith("mitre-") and reference.get("external_id"):
            return reference["external_id"]
    return None


def galaxy_tag(stix_object: dict[str, Any]) -> str | None:
    """The MISP tag for a linked ATT&CK record.

    With an ATT&CK ID it is the galaxy tag of MISP's own MITRE clusters
    (e.g. `misp-galaxy:mitre-attack-pattern="Phishing - T1566"`), which MISP turns
    into the cluster. Without one, a plain `hc-intellab:` tag with the name.
    """
    name = _tag_value(stix_object.get("name", ""))
    if not name:
        return None
    mitre_id = _mitre_id(stix_object)
    object_type = stix_object.get("type")

    galaxy = {
        "intrusion-set": "mitre-intrusion-set",
        "malware": "mitre-malware",
        "tool": "mitre-tool",
        "attack-pattern": "mitre-attack-pattern",
    }.get(object_type)
    if galaxy and mitre_id:
        return f'misp-galaxy:{galaxy}="{name} - {mitre_id}"'

    plain = {
        "intrusion-set": "threat-actor",
        "malware": "software",
        "tool": "software",
        "attack-pattern": "technique",
    }.get(object_type)
    return f'hc-intellab:{plain}="{name}"' if plain else None


def _observable_attributes(observable: dict[str, Any]) -> list[tuple[str, str]]:
    """(MISP type, value) pairs of a STIX cyber observable."""
    object_type = observable.get("type")
    value = observable.get("value")
    if object_type in ("ipv4-addr", "ipv6-addr") and value:
        return [("ip-dst", value)]
    if object_type == "domain-name" and value:
        return [("domain", value)]
    if object_type == "url" and value:
        return [("url", value)]
    if object_type == "email-addr" and value:
        return [("email-src", value)]
    if object_type == "file":
        return [
            (HASH_TYPES[name], hash_value)
            for name, hash_value in (observable.get("hashes") or {}).items()
            if name in HASH_TYPES and hash_value
        ]
    return []


def _other_value_attribute(value: str, value_type: str | None) -> tuple[str, str]:
    """(MISP type, value) for a value the Data API couldn't express as a STIX observable."""
    text = str(value).strip()
    if value_type == "phoneno":
        return ("phone-number", text)
    if value_type == "hash" and len(text) in HASH_LENGTHS:
        return (HASH_LENGTHS[len(text)], text)
    if value_type == "ip":
        return ("ip-dst", text)
    if value_type == "domain":
        return ("domain", text)
    if value_type == "url":
        return ("url", text)
    if value_type == "email":
        return ("email-src", text)
    return ("text", text)


def _is_entity(stix_object: dict[str, Any], has_values: set[str]) -> bool:
    """Whether an object is one of the team's entities, rather than a linked ATT&CK record.

    Every entity has at least one value: either an observable it relates to or
    `x_hc_values`. Linked ATT&CK groups and software have neither, nor an
    `x_hc_entity_type` (they may have an `x_hc_id`, so that one proves nothing).
    """
    if stix_object.get("type") not in ENTITY_TYPES:
        return False
    if "x_hc_entity_type" in stix_object or stix_object.get("x_hc_values"):
        return True
    return stix_object["id"] in has_values


def _date(value: Any) -> str | None:
    text = str(value or "")
    return text[:10] if len(text) >= 10 else None


def build_events(
    objects: list[dict[str, Any]],
    options: EventOptions,
    known_names: dict[str, str] | None = None,
) -> list[EventSpec]:
    """Every entity in the objects of a sync, as the MISP event it should be.

    Args:
        objects: The STIX objects of every page of one sync. Relationships may
            point to entities on other pages; they are resolved across all of them.
        options: Settings that shape every event.
        known_names: Names of entities seen in earlier syncs, by STIX id. A link
            to an entity that is not in this sync is shown with that name.
    """
    by_id: dict[str, dict[str, Any]] = {}
    for stix_object in objects:
        if isinstance(stix_object, dict) and stix_object.get("id"):
            by_id[stix_object["id"]] = stix_object

    relations: dict[str, list[tuple[str, str]]] = defaultdict(list)  # source -> [(type, target)]
    has_values: set[str] = set()
    for stix_object in by_id.values():
        if stix_object.get("type") != "relationship":
            continue
        source, target = stix_object.get("source_ref"), stix_object.get("target_ref")
        if not source or not target:
            continue
        relations[source].append((stix_object.get("relationship_type", "related-to"), target))
        if target.split("--", 1)[0] in OBSERVABLE_TYPES:
            has_values.add(source)

    notes_by_entity: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for stix_object in by_id.values():
        if stix_object.get("type") == "note":
            for ref in stix_object.get("object_refs", []) or []:
                notes_by_entity[ref].append(stix_object)

    entities = [o for o in by_id.values() if _is_entity(o, has_values)]
    names = dict(known_names or {})
    names.update({entity["id"]: str(entity.get("name") or entity["id"]) for entity in entities})

    events = []
    for entity in sorted(entities, key=lambda item: item["id"]):
        events.append(
            _build_event(entity, by_id, relations, notes_by_entity, names, options)
        )
    return events


def _build_event(
    entity: dict[str, Any],
    by_id: dict[str, dict[str, Any]],
    relations: dict[str, list[tuple[str, str]]],
    notes_by_entity: dict[str, list[dict[str, Any]]],
    names: dict[str, str],
    options: EventOptions,
) -> EventSpec:
    stix_id = entity["id"]
    uuid_ = event_uuid(stix_id)
    name = str(entity.get("name") or stix_id)
    entity_type = entity.get("x_hc_entity_type") or ENTITY_TYPE_LABELS.get(entity["type"], "generic")

    # Values: related observables, then the values STIX has no observable for
    pairs: list[tuple[str, str]] = []
    attack_tags: list[str] = []
    related: list[str] = []
    for _, target in relations.get(stix_id, []):
        target_object = by_id.get(target)
        target_type = target.split("--", 1)[0]
        if target_type in OBSERVABLE_TYPES:
            if target_object:
                pairs.extend(_observable_attributes(target_object))
        elif target in names or (target_object is None and target_type in ENTITY_TYPES):
            # Another of the team's entities. The Data API sends its object only
            # when it is in the same sync, so it may be missing here.
            related.append(target)
        elif target_object and target_type in ("intrusion-set", "malware", "tool", "attack-pattern"):
            tag = galaxy_tag(target_object)
            if tag:
                attack_tags.append(tag)

    for value in entity.get("x_hc_values", []) or []:
        pairs.append(_other_value_attribute(value, entity.get("x_hc_value_type")))

    attributes: list[AttributeSpec] = []
    seen: set[tuple[str, str]] = set()
    for misp_type, value in pairs:
        key = (misp_type, value.lower() if misp_type != "text" else value)
        if not value or key in seen:
            continue
        seen.add(key)
        category, is_indicator = ATTRIBUTE_KINDS[misp_type]
        attributes.append(
            AttributeSpec(
                uuid=_child_uuid(uuid_, f"attribute|{misp_type}|{value}"),
                type=misp_type,
                value=value,
                category=category,
                to_ids=options.to_ids and is_indicator,
            )
        )

    # Techniques tagged on the entity's notes are part of what the team knows about it
    notes = sorted(notes_by_entity.get(stix_id, []), key=lambda note: str(note.get("created", "")))
    for note in notes:
        for ref in note.get("object_refs", []) or []:
            if ref.startswith("attack-pattern--") and ref in by_id:
                tag = galaxy_tag(by_id[ref])
                if tag:
                    attack_tags.append(tag)

    tags = [f"tlp:{options.tlp_level}", f'hc-intellab:entity-type="{entity_type}"']
    collection = (entity.get("x_hc_collection") or {}).get("name")
    if collection:
        tags.append(f'hc-intellab:collection="{_tag_value(collection)}"')
    tags.extend(options.extra_tags)
    tags.extend(attack_tags)
    tags = list(dict.fromkeys(tags))

    report = _report(entity, uuid_, name, entity_type, collection, notes, related, by_id, names, options.misp_url)

    return EventSpec(
        stix_id=stix_id,
        uuid=uuid_,
        info=f"{options.event_info_prefix}{name}",
        date=_date(entity.get("created")),
        attributes=attributes,
        tags=tags,
        report=report,
    )


def _report(
    entity: dict[str, Any],
    uuid_: str,
    name: str,
    entity_type: str,
    collection: str | None,
    notes: list[dict[str, Any]],
    related: list[str],
    by_id: dict[str, dict[str, Any]],
    names: dict[str, str],
    misp_url: str = "",
) -> ReportSpec | None:
    """The event report: description, related entities and analyst notes, in Markdown.

    Links are plain `<url>` autolinks: MISP 3 renders those, but shows `[text](url)`
    links as raw text.
    """
    description = str(entity.get("description") or "").strip()
    if not description and not notes and not related:
        return None

    lines = [f"# {name}", "", f"**Type:** {entity_type}" + (f" · **Collection:** {collection}" if collection else ""), ""]
    if description:
        lines += [description, ""]

    if related:
        lines += ["## Related entities", ""]
        known = sorted({t for t in related if t in names}, key=lambda t: names[t].lower())
        base = misp_url.rstrip("/")
        for target in known:
            link = f"<{base}/events/view/{event_uuid(target)}>" if base else f"event {event_uuid(target)}"
            lines.append(f"- **{names[target]}**: {link}")
        hidden = len(set(related)) - len(known)
        if hidden:
            lines.append(f"- {hidden} more not shared by this Data API")
        lines.append("")

    if notes:
        lines += ["## Analyst notes", ""]
        for note in notes:
            author = ", ".join(note.get("authors", []) or []) or "Analyst"
            lines.append(f"### {_date(note.get('created')) or 'Undated'} · {author}")
            lines.append("")
            highlight = str(note.get("x_hc_highlight_text") or "").strip()
            if highlight:
                lines += ["> " + line for line in highlight.splitlines()] + [""]
            content = str(note.get("content") or "").strip()
            if content:
                lines += [content, ""]
            for reference in note.get("external_references", []) or []:
                if reference.get("url"):
                    title = reference.get("source_name")
                    lines += [f"Source: {title}, <{reference['url']}>" if title else f"Source: <{reference['url']}>", ""]
            techniques = [
                by_id[ref].get("name") + (f" ({_mitre_id(by_id[ref])})" if _mitre_id(by_id[ref]) else "")
                for ref in note.get("object_refs", []) or []
                if ref.startswith("attack-pattern--") and ref in by_id and by_id[ref].get("name")
            ]
            if techniques:
                lines += [f"Techniques: {', '.join(techniques)}", ""]

    lines.append("_Synced from HC IntelLab._")
    return ReportSpec(
        uuid=_child_uuid(uuid_, "report"),
        name=f"HC IntelLab: {name}"[:255],
        content="\n".join(lines),
    )
