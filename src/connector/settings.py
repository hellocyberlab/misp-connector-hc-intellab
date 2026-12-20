"""Connector configuration.

Values come from `config.yml` (path in `CONFIG_FILE`, default `../config.yml`)
and environment variables, which win. Every option is `SECTION_OPTION` in the
environment, e.g. `MISP_URL` or `HC_INTELLAB_PAGE_SIZE`. See `config.yml.sample`.
"""

from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, SecretStr, field_validator

TLP_LEVELS = ("clear", "white", "green", "amber", "amber+strict", "red")


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ConnectorConfig(_Section):
    """How the connector runs."""

    duration_period: timedelta = Field(
        default=timedelta(hours=1),
        description="Time between two syncs, as an ISO 8601 duration (e.g. `PT1H`).",
    )
    state_file: Path = Field(
        default=Path("/data/state.json"),
        description="Where the sync checkpoint is kept. Put it on a volume.",
    )
    log_level: Literal["debug", "info", "warning", "error"] = Field(default="info")


class HcIntellabConfig(_Section):
    """Where the intelligence comes from."""

    api_url: HttpUrl = Field(
        description="The Data API URL shown in HC IntelLab. Its format must be STIX 2.1."
    )
    export_key: SecretStr = Field(description="The Data API's auth code.")
    page_size: int = Field(default=100, ge=1, le=500, description="Entities read per request.")
    full_sync_period: timedelta = Field(
        default=timedelta(days=7),
        description="How often to read and write every entity again instead of only what changed.",
    )
    deletions: Literal["ignore", "tag", "delete"] = Field(
        default="ignore",
        description="What to do in MISP when an entity is deleted in HC IntelLab: `ignore`, "
        "`tag` (add `hc-intellab:deleted` and unpublish the event) or `delete` the event.",
    )


class MispConfig(_Section):
    """Where the intelligence goes, and how its events look."""

    url: HttpUrl = Field(description="The MISP instance, e.g. `https://misp.example.org`.")
    key: SecretStr = Field(description="Auth key of a MISP user allowed to create events.")
    verify_ssl: bool = Field(default=True, description="Check MISP's TLS certificate.")
    distribution: int = Field(
        default=0, ge=0, le=4,
        description="Event distribution: 0 your organisation only, 1 this community, "
        "2 connected communities, 3 all communities, 4 sharing group.",
    )
    sharing_group_id: int | None = Field(
        default=None, description="Sharing group of the events, when distribution is 4."
    )
    threat_level_id: int = Field(default=4, ge=1, le=4, description="1 high, 2 medium, 3 low, 4 undefined.")
    analysis: int = Field(default=1, ge=0, le=2, description="0 initial, 1 ongoing, 2 completed.")
    publish: bool = Field(default=False, description="Publish events after each change.")
    to_ids: bool = Field(
        default=True, description="Set the IDS flag on network and file indicators."
    )
    tlp_level: str = Field(default="amber", description="TLP tag added to every event.")
    extra_tags: list[str] = Field(default_factory=list, description="More tags for every event.")
    event_info_prefix: str = Field(default="", description="Text put before each event title.")

    @field_validator("tlp_level")
    @classmethod
    def _tlp(cls, value: str) -> str:
        value = value.strip().lower().removeprefix("tlp:")
        if value not in TLP_LEVELS:
            raise ValueError(f"must be one of {', '.join(TLP_LEVELS)}")
        return value

    @field_validator("extra_tags", mode="before")
    @classmethod
    def _tags(cls, value: Any) -> Any:
        if isinstance(value, str):
            return [tag.strip() for tag in value.split(",") if tag.strip()]
        return value


class ConnectorSettings(BaseModel):
    """Every configuration section."""

    connector: ConnectorConfig = Field(default_factory=ConnectorConfig)
    hc_intellab: HcIntellabConfig
    misp: MispConfig

    @classmethod
    def load(
        cls, environ: dict[str, str] | None = None, config_file: str | Path | None = None
    ) -> ConnectorSettings:
        """Read `config.yml`, then let environment variables override it."""
        environ = dict(os.environ if environ is None else environ)
        path = Path(
            config_file
            or environ.get("CONFIG_FILE")
            or Path(__file__).resolve().parents[2] / "config.yml"
        )

        data: dict[str, dict[str, Any]] = {}
        if path.is_file():
            loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            data = {section: dict(values or {}) for section, values in loaded.items()}

        for section, model in (
            ("connector", ConnectorConfig),
            ("hc_intellab", HcIntellabConfig),
            ("misp", MispConfig),
        ):
            for field in model.model_fields:
                name = f"{section}_{field}".upper()
                if environ.get(name) not in (None, ""):
                    data.setdefault(section, {})[field] = environ[name]

        return cls.model_validate(data)
