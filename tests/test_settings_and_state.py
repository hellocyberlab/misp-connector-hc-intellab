from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from connector.settings import ConnectorSettings
from connector.state import ConnectorState, EventRecord

REQUIRED = {
    "HC_INTELLAB_API_URL": "https://kong.example/v1/data-api/abc",
    "HC_INTELLAB_EXPORT_KEY": "secret",
    "MISP_URL": "https://misp.example",
    "MISP_KEY": "misp-secret",
}


def test_environment_variables(tmp_path):
    settings = ConnectorSettings.load(
        environ={
            **REQUIRED,
            "CONNECTOR_DURATION_PERIOD": "PT30M",
            "HC_INTELLAB_DELETIONS": "tag",
            "MISP_DISTRIBUTION": "1",
            "MISP_TLP_LEVEL": "TLP:GREEN",
            "MISP_EXTRA_TAGS": "source:hc, team:cti",
            "MISP_VERIFY_SSL": "false",
        },
        config_file=tmp_path / "none.yml",
    )
    assert settings.connector.duration_period == timedelta(minutes=30)
    assert settings.hc_intellab.deletions == "tag"
    assert settings.misp.distribution == 1
    assert settings.misp.tlp_level == "green"
    assert settings.misp.extra_tags == ["source:hc", "team:cti"]
    assert settings.misp.verify_ssl is False
    assert settings.hc_intellab.export_key.get_secret_value() == "secret"
    assert "secret" not in repr(settings)


def test_config_file_with_environment_overrides(tmp_path):
    config = tmp_path / "config.yml"
    config.write_text(
        "hc_intellab:\n  api_url: https://kong.example/v1/data-api/abc\n  export_key: from-file\n"
        "misp:\n  url: https://misp.example\n  key: k\n  publish: true\n",
        encoding="utf-8",
    )
    settings = ConnectorSettings.load(environ={"HC_INTELLAB_EXPORT_KEY": "from-env"}, config_file=config)
    assert settings.hc_intellab.export_key.get_secret_value() == "from-env"
    assert settings.misp.publish is True


@pytest.mark.parametrize("name,value", [
    ("MISP_TLP_LEVEL", "purple"),
    ("HC_INTELLAB_PAGE_SIZE", "501"),
    ("HC_INTELLAB_DELETIONS", "revoke"),
    ("MISP_DISTRIBUTION", "7"),
])
def test_invalid_values_are_refused(tmp_path, name, value):
    with pytest.raises(ValidationError):
        ConnectorSettings.load(environ={**REQUIRED, name: value}, config_file=tmp_path / "none.yml")


def test_missing_required_values_are_refused(tmp_path):
    with pytest.raises(ValidationError):
        ConnectorSettings.load(environ={}, config_file=tmp_path / "none.yml")


def test_state_round_trip(tmp_path):
    path = tmp_path / "data" / "state.json"
    assert ConnectorState.load(path) == ConnectorState()

    state = ConnectorState(
        last_synced_at=datetime(2026, 12, 20, tzinfo=timezone.utc),
        events={"threat-actor--1": EventRecord(fingerprint="abc", tags=["tlp:amber"], info="X")},
    )
    state.save(path)
    assert ConnectorState.load(path) == state
    assert [p.name for p in path.parent.iterdir()] == ["state.json"]
