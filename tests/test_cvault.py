"""Cvault testləri — şəbəkəyə bağlı deyil (NVD cavabı mock-lanır).

İşlətmək:  python3 -m unittest discover -s tests -t .
"""
from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cvault import model, store
from cvault.model import CVE

# NVD API-nin real cavab nümunəsi (qısaldılmış).
NVD_SAMPLE = {
    "cve": {
        "id": "CVE-2021-44228",
        "published": "2021-12-10T10:15:09.143",
        "lastModified": "2023-11-07T03:38:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [
            {"lang": "en", "value": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP endpoints (Log4Shell)."},
            {"lang": "es", "value": "İspanca təsvir."},
        ],
        "metrics": {
            "cvssMetricV31": [{
                "cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL",
                             "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
            }],
            "cvssMetricV2": [{
                "cvssData": {"baseScore": 9.3, "vectorString": "AV:N/AC:M/Au:N/C:C/I:C/A:C"},
            }],
        },
        "weaknesses": [
            {"description": [{"lang": "en", "value": "CWE-502"}, {"lang": "en", "value": "CWE-400"}]},
        ],
        "references": [
            {"url": "https://logging.apache.org/log4j/2.x/security.html"},
            {"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"},
        ],
    }
}


class TestModel(unittest.TestCase):
    def test_nvd_cavabı_parçalanır(self) -> None:
        c = CVE.from_nvd(NVD_SAMPLE)
        self.assertEqual(c.id, "CVE-2021-44228")
        self.assertEqual(c.severity, "CRITICAL")
        self.assertEqual(c.score, 10.0)
        self.assertEqual(c.cvss_version, "3.1")
        self.assertEqual(c.year, "2021")
        self.assertEqual(c.published, "2021-12-10")

    def test_ingiliscə_təsvir_seçilir(self) -> None:
        c = CVE.from_nvd(NVD_SAMPLE)
        self.assertIn("Log4Shell", c.description)
        self.assertNotIn("İspanca", c.description)

    def test_cwe_çıxarılır_və_sıralanır(self) -> None:
        c = CVE.from_nvd(NVD_SAMPLE)
        self.assertEqual(c.cwes, ["CWE-400", "CWE-502"])

    def test_v31_v2dən_üstün(self) -> None:
        """CVSS v3.1 varsa, köhnə v2 balı yox, v3.1 seçilməlidir."""
        c = CVE.from_nvd(NVD_SAMPLE)
        self.assertEqual(c.score, 10.0)

    def test_yalnız_v2_olan_cve(self) -> None:
        raw = {"cve": {"id": "CVE-2008-0001", "published": "2008-01-01T00:00:00",
                       "descriptions": [{"lang": "en", "value": "köhnə boşluq"}],
                       "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}]}}}
        c = CVE.from_nvd(raw)
        self.assertEqual(c.cvss_version, "2.0")
        self.assertEqual(c.score, 5.0)

    def test_metriksiz_cve_çökmür(self) -> None:
        raw = {"cve": {"id": "CVE-2099-9999", "published": "2099-01-01T00:00:00",
                       "descriptions": [{"lang": "en", "value": "hələ təhlil olunmayıb"}]}}
        c = CVE.from_nvd(raw)
        self.assertEqual(c.score, 0.0)
        self.assertEqual(c.severity, "")

    def test_severity_sıralaması(self) -> None:
        crit = CVE(id="a", severity="CRITICAL")
        low = CVE(id="b", severity="LOW")
        self.assertGreater(crit.severity_rank, low.severity_rank)

    def test_matches_axtarış(self) -> None:
        c = CVE.from_nvd(NVD_SAMPLE)
        self.assertTrue(c.matches("log4j"))
        self.assertTrue(c.matches("CVE-2021"))
        self.assertTrue(c.matches("cwe-502"))
        self.assertFalse(c.matches("wordpress"))

    def test_gediş_dönüş(self) -> None:
        c = CVE.from_nvd(NVD_SAMPLE)
        c2 = CVE.from_dict(c.to_dict())
        self.assertEqual(c2.id, c.id)
        self.assertEqual(c2.cwes, c.cwes)
        self.assertEqual(c2.score, c.score)


class TestCollection(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cvault-test-"))
        self._orig = store.COLLECTIONS_DIR
        store.COLLECTIONS_DIR = self.tmp

    def tearDown(self) -> None:
        store.COLLECTIONS_DIR = self._orig
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _cve(self, cid: str, sev: str = "HIGH", score: float = 7.5) -> CVE:
        return CVE(id=cid, severity=sev, score=score, description=f"{cid} təsvir",
                   published=f"{cid.split('-')[1]}-01-01")

    def test_əlavə_və_təkrar(self) -> None:
        col = store.Collection("test")
        self.assertTrue(col.add(self._cve("CVE-2021-1")))
        self.assertFalse(col.add(self._cve("CVE-2021-1")))  # təkrar → yenilənir
        self.assertEqual(len(col.cves), 1)

    def test_ciddiliyə_görə_sıralanır(self) -> None:
        col = store.Collection("test")
        col.add(self._cve("CVE-2021-1", "LOW", 3.0))
        col.add(self._cve("CVE-2021-2", "CRITICAL", 9.8))
        col.add(self._cve("CVE-2021-3", "MEDIUM", 5.0))
        sıra = [c.id for c in col.all()]
        self.assertEqual(sıra[0], "CVE-2021-2")  # CRITICAL birinci
        self.assertEqual(sıra[-1], "CVE-2021-1")  # LOW sonuncu

    def test_yaddaşa_yazılıb_oxunur(self) -> None:
        col = store.Collection("test", note="mənim qeydim")
        col.add(self._cve("CVE-2021-44228", "CRITICAL", 10.0))
        col.save()

        geri = store.Collection.load("test")
        self.assertEqual(geri.note, "mənim qeydim")
        self.assertEqual(len(geri.cves), 1)
        self.assertEqual(geri.cves["CVE-2021-44228"].score, 10.0)

    def test_statistika(self) -> None:
        col = store.Collection("test")
        col.add(self._cve("CVE-2021-1", "CRITICAL"))
        col.add(self._cve("CVE-2020-1", "CRITICAL"))
        col.add(self._cve("CVE-2020-2", "HIGH"))
        s = col.stats
        self.assertEqual(s["say"], 3)
        self.assertEqual(s["ciddilik"]["CRITICAL"], 2)
        self.assertEqual(s["il"]["2020"], 2)

    def test_axtarış(self) -> None:
        col = store.Collection("test")
        col.add(CVE(id="CVE-2021-1", description="apache log4j problemi"))
        col.add(CVE(id="CVE-2021-2", description="nginx məsələsi"))
        self.assertEqual(len(col.search("log4j")), 1)
        self.assertEqual(len(col.search("apache")), 1)
        self.assertEqual(len(col.search("windows")), 0)

    def test_silmə(self) -> None:
        col = store.Collection("test")
        col.add(self._cve("CVE-2021-1"))
        self.assertTrue(col.remove("cve-2021-1"))   # böyük-kiçik hərf fərqi olmamalı
        self.assertFalse(col.remove("CVE-2021-1"))
        self.assertEqual(len(col.cves), 0)

    def test_siyahı_və_silmə(self) -> None:
        store.Collection("a").add_and_save = None
        c1 = store.Collection("birinci"); c1.add(self._cve("CVE-2021-1")); c1.save()
        c2 = store.Collection("ikinci"); c2.add(self._cve("CVE-2021-2")); c2.save()
        adlar = {ad for ad, _ in store.Collection.list_all()}
        self.assertEqual(adlar, {"birinci", "ikinci"})
        self.assertTrue(c1.delete())
        adlar = {ad for ad, _ in store.Collection.list_all()}
        self.assertEqual(adlar, {"ikinci"})


class TestMarkdown(unittest.TestCase):
    def test_markdown_ixracı(self) -> None:
        from cvault.report import to_markdown
        col = store.Collection("test", note="izah")
        col.add(CVE(id="CVE-2021-44228", severity="CRITICAL", score=10.0,
                    description="Log4Shell | pipe testi", cwes=["CWE-502"], published="2021-12-10"))
        md = to_markdown(col)
        self.assertIn("# CVE Kolleksiyası: test", md)
        self.assertIn("> izah", md)
        self.assertIn("nvd.nist.gov/vuln/detail/CVE-2021-44228", md)
        self.assertIn("\\|", md)   # pipe simvolu qaçırılmalıdır (cədvəli pozmasın)


if __name__ == "__main__":
    unittest.main(verbosity=2)
