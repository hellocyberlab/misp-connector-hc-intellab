"""Sync checkpoint, kept in a JSON file between runs."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, Field


class EventRecord(BaseModel):
    """What the connector last wrote for one entity."""

    fingerprint: str
    tags: list[str] = Field(default_factory=list)
    info: str = ""


class ConnectorState(BaseModel):
    """Where the next sync starts from.

    Attributes:
        last_synced_at: The `syncedAt` of the last complete sync. The next sync
            asks only for entities changed since then.
        last_full_sync_at: When every entity was last read.
        events: What was last written for each entity, by its STIX id: lets an
            incremental sync skip unchanged entities, and remove only the tags
            the connector itself added.
    """

    last_synced_at: datetime | None = None
    last_full_sync_at: datetime | None = None
    events: dict[str, EventRecord] = Field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> ConnectorState:
        if not path.is_file():
            return cls()
        return cls.model_validate_json(path.read_text(encoding="utf-8"))

    def save(self, path: Path) -> None:
        """Write atomically, so an interrupted write never leaves a broken file."""
        path.parent.mkdir(parents=True, exist_ok=True)
        handle, temp = tempfile.mkstemp(dir=path.parent, prefix=".state-", suffix=".json")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as file:
                json.dump(self.model_dump(mode="json"), file, indent=1)
            os.replace(temp, path)
        except BaseException:
            Path(temp).unlink(missing_ok=True)
            raise
