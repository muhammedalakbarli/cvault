"""Cvault tests - fully offline (network responses are mocked).

Run:  python3 -m unittest discover -s tests -t .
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

# A shortened sample of a real NVD API response.
NVD_SAMPLE = {
    "cve": {
        "id": "CVE-2021-44228",
        "published": "2021-12-10T10:15:09.143",
        "lastModified": "2023-11-07T03:38:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [
            {"lang": "en", "value": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP endpoints (Log4Shell)."},
            {"lang": "es", "value": "Descripcion en espanol."},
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
    def test_parses_nvd_response(self) -> None:
        c = CVE.from_nvd(NVD_SAMPLE)
        self.assertEqual(c.id, "CVE-2021-44228")
        self.assertEqual(c.severity, "CRITICAL")
        self.assertEqual(c.score, 10.0)
        self.assertEqual(c.cvss_version, "3.1")
        self.assertEqual(c.year, "2021")
        self.assertEqual(c.published, "2021-12-10")

    def test_picks_english_description(self) -> None:
        c = CVE.from_nvd(NVD_SAMPLE)
        self.assertIn("Log4Shell", c.description)
        self.assertNotIn("espanol", c.description)

    def test_extracts_and_sorts_cwes(self) -> None:
        c = CVE.from_nvd(NVD_SAMPLE)
        self.assertEqual(c.cwes, ["CWE-400", "CWE-502"])

    def test_v31_preferred_over_v2(self) -> None:
        """When CVSS v3.1 is present, it should be used, not the older v2 score."""
        c = CVE.from_nvd(NVD_SAMPLE)
        self.assertEqual(c.score, 10.0)

    def test_v2_only_cve(self) -> None:
        raw = {"cve": {"id": "CVE-2008-0001", "published": "2008-01-01T00:00:00",
                       "descriptions": [{"lang": "en", "value": "old vulnerability"}],
                       "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}]}}}
        c = CVE.from_nvd(raw)
        self.assertEqual(c.cvss_version, "2.0")
        self.assertEqual(c.score, 5.0)

    def test_cve_without_metrics_does_not_crash(self) -> None:
        raw = {"cve": {"id": "CVE-2099-9999", "published": "2099-01-01T00:00:00",
                       "descriptions": [{"lang": "en", "value": "not analysed yet"}]}}
        c = CVE.from_nvd(raw)
        self.assertEqual(c.score, 0.0)
        self.assertEqual(c.severity, "")

    def test_severity_ranking(self) -> None:
        crit = CVE(id="a", severity="CRITICAL")
        low = CVE(id="b", severity="LOW")
        self.assertGreater(crit.severity_rank, low.severity_rank)

    def test_matches_search(self) -> None:
        c = CVE.from_nvd(NVD_SAMPLE)
        self.assertTrue(c.matches("log4j"))
        self.assertTrue(c.matches("CVE-2021"))
        self.assertTrue(c.matches("cwe-502"))
        self.assertFalse(c.matches("wordpress"))

    def test_roundtrip(self) -> None:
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
        return CVE(id=cid, severity=sev, score=score, description=f"{cid} description",
                   published=f"{cid.split('-')[1]}-01-01")

    def test_add_and_duplicate(self) -> None:
        col = store.Collection("test")
        self.assertTrue(col.add(self._cve("CVE-2021-1")))
        self.assertFalse(col.add(self._cve("CVE-2021-1")))  # duplicate -> updated
        self.assertEqual(len(col.cves), 1)

    def test_sorted_by_severity(self) -> None:
        col = store.Collection("test")
        col.add(self._cve("CVE-2021-1", "LOW", 3.0))
        col.add(self._cve("CVE-2021-2", "CRITICAL", 9.8))
        col.add(self._cve("CVE-2021-3", "MEDIUM", 5.0))
        order = [c.id for c in col.all()]
        self.assertEqual(order[0], "CVE-2021-2")  # CRITICAL first
        self.assertEqual(order[-1], "CVE-2021-1")  # LOW last

    def test_saved_and_loaded(self) -> None:
        col = store.Collection("test", note="my note")
        col.add(self._cve("CVE-2021-44228", "CRITICAL", 10.0))
        col.save()

        back = store.Collection.load("test")
        self.assertEqual(back.note, "my note")
        self.assertEqual(len(back.cves), 1)
        self.assertEqual(back.cves["CVE-2021-44228"].score, 10.0)

    def test_stats(self) -> None:
        col = store.Collection("test")
        col.add(self._cve("CVE-2021-1", "CRITICAL"))
        col.add(self._cve("CVE-2020-1", "CRITICAL"))
        col.add(self._cve("CVE-2020-2", "HIGH"))
        s = col.stats
        self.assertEqual(s["count"], 3)
        self.assertEqual(s["severity"]["CRITICAL"], 2)
        self.assertEqual(s["year"]["2020"], 2)

    def test_search(self) -> None:
        col = store.Collection("test")
        col.add(CVE(id="CVE-2021-1", description="apache log4j issue"))
        col.add(CVE(id="CVE-2021-2", description="nginx matter"))
        self.assertEqual(len(col.search("log4j")), 1)
        self.assertEqual(len(col.search("apache")), 1)
        self.assertEqual(len(col.search("windows")), 0)

    def test_remove(self) -> None:
        col = store.Collection("test")
        col.add(self._cve("CVE-2021-1"))
        self.assertTrue(col.remove("cve-2021-1"))   # case-insensitive
        self.assertFalse(col.remove("CVE-2021-1"))
        self.assertEqual(len(col.cves), 0)

    def test_list_and_delete(self) -> None:
        c1 = store.Collection("first"); c1.add(self._cve("CVE-2021-1")); c1.save()
        c2 = store.Collection("second"); c2.add(self._cve("CVE-2021-2")); c2.save()
        names = {name for name, _ in store.Collection.list_all()}
        self.assertEqual(names, {"first", "second"})
        self.assertTrue(c1.delete())
        names = {name for name, _ in store.Collection.list_all()}
        self.assertEqual(names, {"second"})


class TestMarkdown(unittest.TestCase):
    def test_markdown_export(self) -> None:
        from cvault.report import to_markdown
        col = store.Collection("test", note="explanation")
        col.add(CVE(id="CVE-2021-44228", severity="CRITICAL", score=10.0,
                    description="Log4Shell | pipe test", cwes=["CWE-502"], published="2021-12-10"))
        md = to_markdown(col)
        self.assertIn("# CVE Collection: test", md)
        self.assertIn("> explanation", md)
        self.assertIn("nvd.nist.gov/vuln/detail/CVE-2021-44228", md)
        self.assertIn("\\|", md)   # pipe must be escaped so it does not break the table


class TestPriority(unittest.TestCase):
    def test_kev_outranks_everything(self) -> None:
        """A medium CVE in KEV should outrank a critical CVE that is not exploited."""
        kev_medium = CVE(id="a", severity="MEDIUM", score=5.0, kev=True, epss=0.1)
        critical_clean = CVE(id="b", severity="CRITICAL", score=9.8, kev=False, epss=0.02)
        self.assertGreater(kev_medium.priority, critical_clean.priority)

    def test_ransomware_is_highest(self) -> None:
        self.assertEqual(CVE(id="a", kev=True, kev_ransomware=True).priority, 100)
        self.assertEqual(CVE(id="b", kev=True, kev_ransomware=False).priority, 95)

    def test_non_kev_capped_at_89(self) -> None:
        maxed = CVE(id="a", severity="CRITICAL", score=10.0, kev=False, epss=1.0)
        self.assertLessEqual(maxed.priority, 89)

    def test_epss_raises_priority(self) -> None:
        low = CVE(id="a", score=6.0, epss=0.01)
        high = CVE(id="b", score=6.0, epss=0.95)
        self.assertGreater(high.priority, low.priority)

    def test_labels(self) -> None:
        self.assertEqual(CVE(id="a", kev=True).priority_label, "URGENT")
        self.assertEqual(CVE(id="b", score=1.0, epss=0.0).priority_label, "LOW")


class TestEnrich(unittest.TestCase):
    def setUp(self) -> None:
        from cvault import enrich
        self.enrich = enrich
        self._orig_fetch = enrich.fetch_epss
        # Mock the KEV catalogue (offline).
        self.kev = enrich.KEVCatalog({
            "CVE-2021-44228": {"ransomware": True, "due": "2021-12-24",
                               "vendor": "Apache", "product": "Log4j", "action": "apply patch", "added": "2021-12-10"},
            "CVE-2014-0160": {"ransomware": False, "due": "2022-05-25",
                              "vendor": "OpenSSL", "product": "OpenSSL", "action": "apply patch", "added": "2022-05-04"},
        })

    def tearDown(self) -> None:
        self.enrich.fetch_epss = self._orig_fetch

    def test_kev_matching(self) -> None:
        self.enrich.fetch_epss = lambda ids: {}   # disable EPSS
        cves = [CVE(id="CVE-2021-44228", score=10.0), CVE(id="CVE-2099-0001", score=2.0)]
        k, e = self.enrich.enrich(cves, self.kev, use_epss=False)
        self.assertEqual(k, 1)
        self.assertTrue(cves[0].kev)
        self.assertTrue(cves[0].kev_ransomware)
        self.assertEqual(cves[0].kev_due, "2021-12-24")
        self.assertFalse(cves[1].kev)

    def test_epss_matching(self) -> None:
        self.enrich.fetch_epss = lambda ids: {"CVE-2021-44228": (0.975, 0.999)}
        cves = [CVE(id="CVE-2021-44228", score=10.0)]
        k, e = self.enrich.enrich(cves, self.kev)
        self.assertEqual(e, 1)
        self.assertAlmostEqual(cves[0].epss, 0.975)
        self.assertAlmostEqual(cves[0].epss_percentile, 0.999)

    def test_re_enrichment_clears_stale_kev(self) -> None:
        """A CVE removed from KEV should have its flag cleared on re-enrichment."""
        self.enrich.fetch_epss = lambda ids: {}
        cve = CVE(id="CVE-2099-0001", kev=True, kev_ransomware=True)  # stale (wrong) flag
        self.enrich.enrich([cve], self.kev, use_epss=False)
        self.assertFalse(cve.kev)
        self.assertFalse(cve.kev_ransomware)

    def test_enrichment_survives_roundtrip(self) -> None:
        cve = CVE(id="CVE-2021-44228", kev=True, kev_ransomware=True,
                  kev_due="2021-12-24", epss=0.97, epss_percentile=0.99)
        back = CVE.from_dict(cve.to_dict())
        self.assertTrue(back.kev)
        self.assertEqual(back.priority, 100)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestCVSS(unittest.TestCase):
    def test_known_scores(self) -> None:
        from cvault.cvss import base_score
        # Log4Shell (scope changed, full impact) = 10.0
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        # Heartbleed = 7.5
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), 7.5)

    def test_severity_mapping(self) -> None:
        from cvault.cvss import severity_of
        self.assertEqual(severity_of(0.0), "NONE")
        self.assertEqual(severity_of(3.9), "LOW")
        self.assertEqual(severity_of(6.9), "MEDIUM")
        self.assertEqual(severity_of(8.9), "HIGH")
        self.assertEqual(severity_of(9.8), "CRITICAL")

    def test_bad_vector_returns_zero(self) -> None:
        from cvault.cvss import base_score
        self.assertEqual(base_score("garbage"), 0.0)
        self.assertEqual(base_score(""), 0.0)


class TestParsers(unittest.TestCase):
    def test_requirements_only_exact_pins(self) -> None:
        from cvault.parsers import parse_requirements
        pkgs = parse_requirements("django==3.2.0\nrequests == 2.31.0\nflask>=2.0\n# c\n-e .\n")
        self.assertEqual(pkgs, [("PyPI", "django", "3.2.0"), ("PyPI", "requests", "2.31.0")])

    def test_package_json_skips_ranges(self) -> None:
        from cvault.parsers import parse_package_json
        pkgs = parse_package_json('{"dependencies":{"lodash":"4.17.15","react":"^18.0.0"}}')
        self.assertEqual(pkgs, [("npm", "lodash", "4.17.15")])

    def test_package_lock_v2(self) -> None:
        from cvault.parsers import parse_package_lock
        lock = '{"packages":{"":{"name":"root"},"node_modules/lodash":{"version":"4.17.15"}}}'
        self.assertEqual(parse_package_lock(lock), [("npm", "lodash", "4.17.15")])


class TestOSV(unittest.TestCase):
    OSV_VULN = {
        "id": "GHSA-xxxx",
        "summary": "SQL injection in example",
        "published": "2022-01-01T00:00:00Z",
        "aliases": ["CVE-2022-1234", "PYSEC-2022-1"],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.2.5"}]}]}],
    }

    def test_builds_cve_from_osv(self) -> None:
        from cvault.osv import _cve_from_osv
        cve, fixed = _cve_from_osv(self.OSV_VULN)
        self.assertEqual(cve.id, "CVE-2022-1234")      # prefers CVE alias over GHSA
        self.assertEqual(cve.severity, "CRITICAL")     # computed from vector (9.8)
        self.assertEqual(fixed, "3.2.5")

    def test_no_cve_alias_uses_osv_id(self) -> None:
        from cvault.osv import _cve_from_osv
        vuln = {"id": "GHSA-only", "aliases": [], "severity": [], "summary": "x"}
        cve, _ = _cve_from_osv(vuln)
        self.assertEqual(cve.id, "GHSA-only")

    def test_dedup_picks_nearest_upgrade(self) -> None:
        from cvault.osv import Finding, dedup_findings
        cve = CVE(id="CVE-2021-23337", severity="HIGH", score=7.2)
        # same CVE, two branches: 4.17.21 and 4.18.0; installed 4.17.15 -> nearest is 4.17.21
        a = Finding("npm", "lodash", "4.17.15", cve, "GHSA-a", "4.17.21")
        b = Finding("npm", "lodash", "4.17.15", cve, "GHSA-a", "4.18.0")
        out = dedup_findings([a, b])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].fixed_version, "4.17.21")
