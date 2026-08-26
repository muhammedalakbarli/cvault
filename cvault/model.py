"""CVE məlumat modeli — NVD API cavabını sadə, işlək obyektə çevirir."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0, "": 0}


@dataclass
class CVE:
    id: str
    published: str = ""
    modified: str = ""
    status: str = ""
    description: str = ""
    score: float = 0.0
    severity: str = ""
    vector: str = ""
    cvss_version: str = ""
    cwes: list[str] = field(default_factory=list)
    refs: list[str] = field(default_factory=list)

    # ---------- NVD cavabından qurma ----------

    @classmethod
    def from_nvd(cls, raw: dict) -> "CVE":
        cve = raw["cve"] if "cve" in raw else raw
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break

        score, severity, vector, ver = 0.0, "", "", ""
        metrics = cve.get("metrics", {})
        for key, v in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
            if key in metrics and metrics[key]:
                entry = metrics[key][0]
                data = entry.get("cvssData", {})
                score = float(data.get("baseScore", 0.0))
                severity = data.get("baseSeverity") or entry.get("baseSeverity", "")
                vector = data.get("vectorString", "")
                ver = v
                break

        cwes = sorted({
            d2["value"]
            for w in cve.get("weaknesses", [])
            for d2 in w.get("description", [])
            if d2.get("value", "").startswith("CWE-")
        })
        refs = [r["url"] for r in cve.get("references", [])][:12]

        return cls(
            id=cve["id"],
            published=cve.get("published", "")[:10],
            modified=cve.get("lastModified", "")[:10],
            status=cve.get("vulnStatus", ""),
            description=desc,
            score=score,
            severity=(severity or "").upper(),
            vector=vector,
            cvss_version=ver,
            cwes=cwes,
            refs=refs,
        )

    @property
    def year(self) -> str:
        parts = self.id.split("-")
        return parts[1] if len(parts) >= 2 else "?"

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)

    def matches(self, text: str) -> bool:
        text = text.lower()
        return (text in self.id.lower()
                or text in self.description.lower()
                or any(text in c.lower() for c in self.cwes))

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "CVE":
        return cls(**d)
