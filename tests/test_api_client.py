from datetime import datetime, timezone

import pytest
import requests

from hc_intellab_client import DataApiError, DataApiFormatError, HcIntellabClient


class FakeResponse:
    def __init__(self, status, body):
        self.status_code = status
        self._body = body
        self.reason = "reason"

    def json(self):
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code))


class FakeSession(requests.Session):
    def __init__(self, response):
        super().__init__()
        self.response = response
        self.sent = []

    def get(self, url, params=None, timeout=None):
        self.sent.append((url, params, dict(self.headers)))
        return self.response


def client_with(response):
    session = FakeSession(response)
    return HcIntellabClient("https://kong.example/v1/data-api/abc/", "the-key", session=session), session


def test_reads_a_page_with_the_auth_code_and_sync_parameters(page):
    client, session = client_with(FakeResponse(200, page))
    result = client.read_page(limit=50, offset=100, updated_since=datetime(2026, 12, 1, tzinfo=timezone.utc))

    url, params, headers = session.sent[0]
    assert url == "https://kong.example/v1/data-api/abc"
    assert params == {"limit": 50, "offset": 100, "updatedSince": "2026-12-01T00:00:00+00:00"}
    assert headers["X-Export-Key"] == "the-key"
    assert result.pagination.next_offset is None
    assert len(result.objects) == len(page["objects"])


def test_json_format_is_refused():
    client, _ = client_with(FakeResponse(200, {"data": [], "pagination": {}}))
    with pytest.raises(DataApiFormatError):
        client.read_page(limit=1)


@pytest.mark.parametrize("status", [401, 403, 404])
def test_refusals_explain_what_to_check(status):
    client, _ = client_with(FakeResponse(status, {"message": "Invalid auth code"}))
    with pytest.raises(DataApiError):
        client.read_page(limit=1)


def test_url_must_include_the_api_id():
    with pytest.raises(ValueError):
        HcIntellabClient("not a url", "k")
