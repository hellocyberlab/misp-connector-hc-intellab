"""HTTP client for the HC IntelLab Data API.

A Data API is created in HC IntelLab (Data API page) and has its own URL,
`https://<host>/v1/data-api/<api-id>`, and an auth code sent in the
`X-Export-Key` header. With its format set to STIX 2.1 it returns one page of the
team's shared entities as a STIX bundle, plus two HC IntelLab fields:

    x_hc_pagination: {total, limit, offset, nextOffset}
    x_hc_sync:       {syncedAt, updatedSince, deleted?: [{id, deletedAt, stixId}]}

Pass the `syncedAt` of the first page of one sync as `updatedSince` of the next
to only get what changed. The first page of such a sync also lists the entities
deleted since then.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from hc_intellab_client.models import DataApiPage

EXPORT_KEY_HEADER = "X-Export-Key"
USER_AGENT = "misp-connector-hc-intellab"


class DataApiError(Exception):
    """Raised when the Data API refuses a request (wrong auth code, plan, ...)."""


class DataApiFormatError(DataApiError):
    """Raised when the Data API isn't set to return STIX 2.1."""


class HcIntellabClient:
    """Reads pages of a team's entities from one HC IntelLab Data API.

    Requests are retried with backoff on 408, 429 and 5xx responses.
    """

    def __init__(
        self,
        api_url: str,
        export_key: str,
        *,
        timeout: int = 60,
        session: requests.Session | None = None,
    ) -> None:
        """Args:
        api_url: The URL shown on the Data API page in HC IntelLab,
            e.g. `https://kong.hellocyberlab.io/v1/data-api/<api-id>`.
        export_key: The Data API's auth code.
        timeout: Request timeout in seconds.
        session: A requests session to use. Replaced in tests.
        """
        url = api_url.strip().rstrip("/")
        base_url, _, api_id = url.rpartition("/")
        if not base_url.startswith("http") or not api_id:
            raise ValueError(
                "HC_INTELLAB_API_URL must be the full Data API URL, "
                "e.g. https://kong.hellocyberlab.io/v1/data-api/<api-id>"
            )

        self._url = url
        self._timeout = timeout
        self._session = session or requests.Session()
        self._session.headers.update(
            {EXPORT_KEY_HEADER: export_key, "Accept": "application/json", "User-Agent": USER_AGENT}
        )
        retry = Retry(
            total=5,
            backoff_factor=2,
            status_forcelist=(408, 429, 500, 502, 503, 504),
            allowed_methods=("GET",),
            respect_retry_after_header=True,
        )
        self._session.mount("https://", HTTPAdapter(max_retries=retry))
        self._session.mount("http://", HTTPAdapter(max_retries=retry))

    def read_page(
        self,
        *,
        limit: int,
        offset: int = 0,
        updated_since: datetime | None = None,
    ) -> DataApiPage:
        """Read one page of entities as a STIX bundle.

        Args:
            limit: Entities per page (the Data API allows 1 to 500).
            offset: How many entities to skip.
            updated_since: Only entities changed since then. On the first page
                this also returns the entities deleted since then.

        Raises:
            DataApiError: If the Data API refuses the request.
            DataApiFormatError: If the Data API returns its JSON format.
        """
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if updated_since is not None:
            params["updatedSince"] = updated_since.isoformat()

        response = self._session.get(self._url, params=params, timeout=self._timeout)
        if response.status_code in (401, 403):
            raise DataApiError(
                f"HC IntelLab refused the request ({response.status_code}): "
                f"{_message(response)}. Check HC_INTELLAB_EXPORT_KEY, that the Data API "
                "is enabled, and that the team's plan includes the Data API."
            )
        if response.status_code == 404:
            raise DataApiError("Data API not found: check HC_INTELLAB_API_URL.")
        response.raise_for_status()

        body = response.json()
        if not isinstance(body, dict) or body.get("type") != "bundle":
            raise DataApiFormatError(
                "This Data API doesn't return STIX. In HC IntelLab, open the Data API "
                "and set its format to STIX 2.1."
            )

        return DataApiPage.model_validate(body)


def _message(response: requests.Response) -> str:
    try:
        return str(response.json().get("message") or response.reason)
    except ValueError:
        return response.reason or "no details"
