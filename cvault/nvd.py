"""NVD API client - a fetcher that respects the rate limit and retries on failure.

Without an API key, NVD allows 5 requests per 30 seconds, so we wait a safe interval
between requests. With a key (NVD_API_KEY environment variable) the limit is higher.
"""
from __future__ import annotations

import json
import os
import time
import urllib.parse
import urllib.request
from typing import Callable, Iterator

from .model import CVE

BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 200                      # CVEs fetched per request (max 2000)
NO_KEY_DELAY = 6.5              # no key: 30s/5 = 6s, use 6.5 to be safe
KEY_DELAY = 0.7                 # with a key, much faster


class NVDError(Exception):
    pass


class NVDClient:
    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key or os.environ.get("NVD_API_KEY")
        self.delay = KEY_DELAY if self.api_key else NO_KEY_DELAY
        self._last_call = 0.0

    def _throttle(self) -> None:
        wait = self.delay - (time.monotonic() - self._last_call)
        if wait > 0:
            time.sleep(wait)
        self._last_call = time.monotonic()

    def _get(self, params: dict) -> dict:
        query = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        req = urllib.request.Request(f"{BASE}?{query}", headers={"User-Agent": "cvault/0.1"})
        if self.api_key:
            req.add_header("apiKey", self.api_key)

        for attempt in range(4):
            self._throttle()
            try:
                with urllib.request.urlopen(req, timeout=40) as r:
                    return json.load(r)
            except urllib.error.HTTPError as e:
                if e.code in (403, 429, 503) and attempt < 3:
                    time.sleep(self.delay * (attempt + 2))   # back off
                    continue
                raise NVDError(f"HTTP {e.code}: {e.reason}") from e
            except urllib.error.URLError as e:
                if attempt < 3:
                    time.sleep(self.delay)
                    continue
                raise NVDError(f"network error: {e.reason}") from e
        raise NVDError("retries exhausted")

    # ---------- search ----------

    def search(
        self,
        keyword: str | None = None,
        severity: str | None = None,
        cwe: str | None = None,
        limit: int = 100,
        on_page: Callable[[int, int], None] | None = None,
    ) -> Iterator[CVE]:
        """Fetch CVEs matching the given filters, page by page, up to `limit`."""
        params_base = {
            "keywordSearch": keyword,
            "cvssV3Severity": severity.upper() if severity else None,
            "cweId": cwe.upper() if cwe else None,
        }
        got = 0
        start = 0
        while got < limit:
            page = min(PAGE, limit - got)
            data = self._get({**params_base, "resultsPerPage": page, "startIndex": start})
            total = data.get("totalResults", 0)
            vulns = data.get("vulnerabilities", [])
            if not vulns:
                break
            for raw in vulns:
                yield CVE.from_nvd(raw)
                got += 1
                if got >= limit:
                    break
            start += len(vulns)
            if on_page:
                on_page(min(got, limit), min(total, limit))
            if start >= total:
                break

    def by_id(self, cve_id: str) -> CVE | None:
        data = self._get({"cveId": cve_id.upper()})
        vulns = data.get("vulnerabilities", [])
        return CVE.from_nvd(vulns[0]) if vulns else None
