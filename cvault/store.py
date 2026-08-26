"""Local collection storage.

Each collection is a JSON file (data/collections/<name>.json). A collection is a
themed set of CVEs: "log4shell", "sudo-privesc", "learned", etc. Adding an existing
CVE updates it in place instead of duplicating.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from .model import CVE

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
COLLECTIONS_DIR = DATA_DIR / "collections"


class Collection:
    def __init__(self, name: str, cves: dict[str, CVE] | None = None,
                 note: str = "", created: str = "") -> None:
        self.name = name
        self.cves = cves or {}
        self.note = note
        self.created = created or time.strftime("%Y-%m-%d")

    # ---------- operations ----------

    def add(self, cve: CVE) -> bool:
        """True if newly added, False if it already existed (updated)."""
        is_new = cve.id not in self.cves
        self.cves[cve.id] = cve
        return is_new

    def remove(self, cve_id: str) -> bool:
        return self.cves.pop(cve_id.upper(), None) is not None

    def all(self) -> list[CVE]:
        return sorted(self.cves.values(),
                      key=lambda c: (-c.severity_rank, -c.score, c.id))

    def search(self, text: str) -> list[CVE]:
        return [c for c in self.all() if c.matches(text)]

    @property
    def stats(self) -> dict:
        by_sev: dict[str, int] = {}
        by_year: dict[str, int] = {}
        for c in self.cves.values():
            by_sev[c.severity or "NONE"] = by_sev.get(c.severity or "NONE", 0) + 1
            by_year[c.year] = by_year.get(c.year, 0) + 1
        return {"count": len(self.cves), "severity": by_sev, "year": by_year}

    # ---------- disk ----------

    def path(self) -> Path:
        return COLLECTIONS_DIR / f"{self.name}.json"

    def save(self) -> None:
        COLLECTIONS_DIR.mkdir(parents=True, exist_ok=True)
        payload = {
            "name": self.name,
            "note": self.note,
            "created": self.created,
            "updated": time.strftime("%Y-%m-%d"),
            "cves": [c.to_dict() for c in self.all()],
        }
        self.path().write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                               encoding="utf-8")

    @classmethod
    def load(cls, name: str) -> "Collection":
        p = COLLECTIONS_DIR / f"{name}.json"
        if not p.exists():
            return cls(name)
        raw = json.loads(p.read_text(encoding="utf-8"))
        cves = {c["id"]: CVE.from_dict(c) for c in raw.get("cves", [])}
        return cls(raw.get("name", name), cves, raw.get("note", ""), raw.get("created", ""))

    def delete(self) -> bool:
        if self.path().exists():
            self.path().unlink()
            return True
        return False

    @staticmethod
    def list_all() -> list[tuple[str, int]]:
        if not COLLECTIONS_DIR.exists():
            return []
        out = []
        for p in sorted(COLLECTIONS_DIR.glob("*.json")):
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                out.append((raw.get("name", p.stem), len(raw.get("cves", []))))
            except json.JSONDecodeError:
                continue
        return out
