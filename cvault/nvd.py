"""NVD API klienti — sürət limitini gözləyən, təkrar cəhd edən çəkici.

NVD açar olmadan hər 30 saniyədə 5 sorğuya icazə verir. Ona görə sorğular arasında
təhlükəsiz fasilə qoyuruq. Açar varsa (NVD_API_KEY mühit dəyişəni), limit yüksəkdir.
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
PAGE = 200                      # bir sorğuda çəkilən CVE sayı (maks 2000)
NO_KEY_DELAY = 6.5              # açarsız: 30san/5 = 6san, ehtiyatla 6.5
KEY_DELAY = 0.7                 # açarla daha sürətli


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
                    time.sleep(self.delay * (attempt + 2))   # geri çəkilmə
                    continue
                raise NVDError(f"HTTP {e.code}: {e.reason}") from e
            except urllib.error.URLError as e:
                if attempt < 3:
                    time.sleep(self.delay)
                    continue
                raise NVDError(f"şəbəkə xətası: {e.reason}") from e
        raise NVDError("təkrar cəhdlər tükəndi")

    # ---------- axtarış ----------

    def search(
        self,
        keyword: str | None = None,
        severity: str | None = None,
        cwe: str | None = None,
        limit: int = 100,
        on_page: Callable[[int, int], None] | None = None,
    ) -> Iterator[CVE]:
        """Verilmiş şərtlərə uyğun CVE-ləri səhifə-səhifə çəkir (limitə qədər)."""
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
