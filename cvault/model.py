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
    # --- zənginləşdirmə (KEV + EPSS) ---
    kev: bool = False                 # CISA-nın "istismar olunan" siyahısındadır?
    kev_ransomware: bool = False      # ransomware kampaniyalarında istifadə olunur?
    kev_due: str = ""                 # CISA-nın yamaq üçün son tarixi
    epss: float = 0.0                 # növbəti 30 gündə istismar ehtimalı (0-1)
    epss_percentile: float = 0.0      # bütün CVE-lər arasında sıralama (0-1)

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
    def priority(self) -> int:
        """0-100 "əvvəlcə bunu düzəlt" balı — professional prioritetləşdirmənin əsası.

        Məntiq (CISA/FIRST tövsiyələrinə uyğun):
          * KEV-də olan boşluq HƏMİŞƏ hər şeydən üstündür — çünki artıq istismar olunur.
            Nəzəri CVSS balı deyil, real hücum faktı önəmlidir.
          * KEV-də deyilsə: CVSS ciddiliyi (ağırlıq) + EPSS ehtimalı (nə qədər mümkün)
            birləşir, amma tavan 89-dur ki, heç vaxt KEV-dən yuxarı qalxmasın.
        """
        if self.kev:
            return 100 if self.kev_ransomware else 95
        raw = self.score * 6 + self.epss * 40      # maks 60 + 40 = 100
        return min(89, round(raw))

    @property
    def priority_label(self) -> str:
        p = self.priority
        if p >= 95:
            return "TƏCİLİ"        # KEV — real istismar olunur
        if p >= 70:
            return "YÜKSƏK"
        if p >= 40:
            return "ORTA"
        return "AŞAĞI"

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
