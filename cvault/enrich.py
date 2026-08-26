"""Zənginləşdirmə — CVE-ləri istismar məlumatı ilə tamamlayır.

İki açıq mənbə:
  * CISA KEV — real istismar olunan boşluqların rəsmi siyahısı. Bütöv kataloq bir
    JSON-dur; onu keşləyib təkrar-təkrar yükləmirik.
  * FIRST.org EPSS — hər CVE üçün istismar ehtimalı. Toplu sorğu dəstəkləyir
    (bir sorğuda çoxlu CVE), ona görə sürətlidir.

Professional aləti sıradan fərqləndirən budur: "bu boşluq nə qədər ciddidir" yox,
"bu boşluq real dünyada istismar olunurmu" sualına cavab verir.
"""
from __future__ import annotations

import json
import time
import urllib.request
from pathlib import Path

from .model import CVE
from .store import DATA_DIR

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_CACHE = DATA_DIR / "kev_cache.json"
KEV_MAX_AGE = 24 * 3600            # keş 24 saat etibarlıdır
EPSS_BATCH = 100                    # bir EPSS sorğusunda maks CVE sayı


class EnrichError(Exception):
    pass


# ------------------------------------------------------------------- KEV

class KEVCatalog:
    """CISA-nın istismar olunan boşluqlar kataloqu — CVE ID üzrə sürətli axtarış."""

    def __init__(self, entries: dict[str, dict], fetched: float = 0.0) -> None:
        self.entries = entries      # cveID -> {ransomware, due, ...}
        self.fetched = fetched

    def get(self, cve_id: str) -> dict | None:
        return self.entries.get(cve_id.upper())

    @property
    def count(self) -> int:
        return len(self.entries)

    @classmethod
    def load(cls, force: bool = False) -> "KEVCatalog":
        """Keşdən oxuyur; keş köhnə və ya yoxdursa yenidən yükləyir."""
        if not force and KEV_CACHE.exists():
            age = time.time() - KEV_CACHE.stat().st_mtime
            if age < KEV_MAX_AGE:
                raw = json.loads(KEV_CACHE.read_text(encoding="utf-8"))
                return cls(raw["entries"], raw.get("fetched", 0.0))
        return cls._download()

    @classmethod
    def _download(cls) -> "KEVCatalog":
        try:
            req = urllib.request.Request(KEV_URL, headers={"User-Agent": "cvault/0.1"})
            with urllib.request.urlopen(req, timeout=40) as r:
                data = json.load(r)
        except Exception as e:
            # Yükləmə alınmasa, köhnə keş varsa ondan istifadə et (offline dözümlülük).
            if KEV_CACHE.exists():
                raw = json.loads(KEV_CACHE.read_text(encoding="utf-8"))
                return cls(raw["entries"], raw.get("fetched", 0.0))
            raise EnrichError(f"KEV yüklənə bilmədi: {e}") from e

        entries = {}
        for v in data.get("vulnerabilities", []):
            entries[v["cveID"]] = {
                "ransomware": v.get("knownRansomwareCampaignUse", "").lower() == "known",
                "due": v.get("dueDate", ""),
                "vendor": v.get("vendorProject", ""),
                "product": v.get("product", ""),
                "action": v.get("requiredAction", ""),
                "added": v.get("dateAdded", ""),
            }
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        KEV_CACHE.write_text(json.dumps({"fetched": time.time(), "entries": entries},
                                        ensure_ascii=False), encoding="utf-8")
        return cls(entries, time.time())


# ------------------------------------------------------------------ EPSS

def fetch_epss(cve_ids: list[str]) -> dict[str, tuple[float, float]]:
    """CVE ID-lər üçün (epss, percentile) qaytarır. Toplu sorğu ilə."""
    out: dict[str, tuple[float, float]] = {}
    ids = [c.upper() for c in cve_ids]
    for i in range(0, len(ids), EPSS_BATCH):
        chunk = ids[i:i + EPSS_BATCH]
        url = f"{EPSS_URL}?cve={','.join(chunk)}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "cvault/0.1"})
            with urllib.request.urlopen(req, timeout=40) as r:
                data = json.load(r)
        except Exception as e:
            raise EnrichError(f"EPSS yüklənə bilmədi: {e}") from e
        for d in data.get("data", []):
            try:
                out[d["cve"]] = (float(d["epss"]), float(d["percentile"]))
            except (KeyError, ValueError):
                continue
    return out


# --------------------------------------------------------------- birləşmə

def enrich(cves: list[CVE], kev: KEVCatalog | None = None,
           use_epss: bool = True) -> tuple[int, int]:
    """CVE-ləri yerində zənginləşdirir. (kev_sayı, epss_sayı) qaytarır."""
    kev = kev or KEVCatalog.load()
    kev_hits = 0
    for c in cves:
        entry = kev.get(c.id)
        if entry:
            c.kev = True
            c.kev_ransomware = entry["ransomware"]
            c.kev_due = entry["due"]
            kev_hits += 1
        else:
            c.kev = c.kev_ransomware = False
            c.kev_due = ""

    epss_hits = 0
    if use_epss and cves:
        scores = fetch_epss([c.id for c in cves])
        for c in cves:
            if c.id in scores:
                c.epss, c.epss_percentile = scores[c.id]
                epss_hits += 1
    return kev_hits, epss_hits
