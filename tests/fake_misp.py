"""An in-memory MISP with the calls `MispWriter` makes."""

from __future__ import annotations

import copy
import itertools
from typing import Any


class FakeMisp:
    def __init__(self) -> None:
        self.events: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple] = []
        self.fail_on: set[str] = set()
        self._ids = itertools.count(1)

    def _log(self, *call) -> None:
        self.calls.append(call)
        if call[0] in self.fail_on:
            raise RuntimeError(f"MISP refused {call[0]}")

    def _event(self, event_uuid: str) -> dict[str, Any]:
        return self.events[event_uuid]

    def get_event(self, event_uuid):
        event = self.events.get(event_uuid)
        return copy.deepcopy(event) if event else None

    def add_event(self, event):
        self._log("add_event", event["uuid"])
        stored = copy.deepcopy(event)
        for attribute in stored["Attribute"]:
            attribute["id"] = str(next(self._ids))
        stored.setdefault("EventReport", [])
        stored["published"] = False
        self.events[event["uuid"]] = stored

    def update_event_metadata(self, event_uuid, changes):
        self._log("update_event_metadata", event_uuid, changes)
        self._event(event_uuid).update(changes)

    def delete_event(self, event_uuid):
        self._log("delete_event", event_uuid)
        del self.events[event_uuid]

    def add_attribute(self, event_uuid, attribute):
        self._log("add_attribute", event_uuid, attribute["value"])
        if any(a["uuid"] == attribute["uuid"] for e in self.events.values() for a in e["Attribute"]):
            raise RuntimeError("The UUID provided is not unique")  # as MISP, deleted attributes included
        self._event(event_uuid)["Attribute"].append({**copy.deepcopy(attribute), "id": str(next(self._ids))})

    def delete_attribute(self, attribute_uuid):
        self._log("delete_attribute", attribute_uuid)
        for event in self.events.values():
            for attribute in event["Attribute"]:
                if attribute["uuid"] == attribute_uuid:
                    attribute["deleted"] = True

    def restore_attribute(self, attribute_id):
        self._log("restore_attribute", attribute_id)
        for event in self.events.values():
            for attribute in event["Attribute"]:
                if attribute["id"] == attribute_id:
                    attribute["deleted"] = False

    def add_tag(self, entity_uuid, tag):
        self._log("add_tag", entity_uuid, tag)
        self._event(entity_uuid)["Tag"].append({"name": tag})

    def remove_tag(self, entity_uuid, tag):
        self._log("remove_tag", entity_uuid, tag)
        event = self._event(entity_uuid)
        event["Tag"] = [t for t in event["Tag"] if t["name"] != tag]

    def add_report(self, event_uuid, report):
        self._log("add_report", event_uuid)
        self._event(event_uuid)["EventReport"].append({**copy.deepcopy(report), "id": str(next(self._ids))})

    def update_report(self, report):
        self._log("update_report", report["uuid"])
        for event in self.events.values():
            for current in event["EventReport"]:
                if current["uuid"] == report["uuid"]:
                    current.update(report)

    def publish(self, event_uuid):
        self._log("publish", event_uuid)
        self._event(event_uuid)["published"] = True

    def unpublish(self, event_uuid):
        self._log("unpublish", event_uuid)
        self._event(event_uuid)["published"] = False

    def live_values(self, event_uuid) -> list[str]:
        return [a["value"] for a in self._event(event_uuid)["Attribute"] if not a.get("deleted")]

    def tags(self, event_uuid) -> list[str]:
        return [t["name"] for t in self._event(event_uuid)["Tag"]]
