"""OSV.dev client — turns installed packages into precise vulnerability findings.

OSV.dev (Open Source Vulnerabilities, run by Google) answers the daily question:
"given this exact package and version, what is it vulnerable to?" — with no guessing.
This is what makes a scanner accurate instead of noisy keyword matching.
"""
from __future__ import annotations

import json
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .cvss import base_score, severity_of
from .model import CVE
from .parsers import Package

QUERY_URL = "https://api.osv.dev/v1/query"


class OSVError(Exception):
    pass


@dataclass
class Finding:
    """One vulnerable package: the CVE plus the fix context a developer needs."""

    ecosystem: str
    package: str
    version: str
    cve: CVE
    osv_id: str = ""           # e.g. GHSA-... (the advisory id)
    fixed_version: str = ""    # the version to upgrade to (empty if unknown)

    @property
    def priority(self) -> int:
        return self.cve.priority

    @property
    def fix_hint(self) -> str:
        return f"upgrade to {self.fixed_version}" if self.fixed_version else "no fixed version listed"


def _cve_from_osv(vuln: dict) -> tuple[CVE, str]:
    """Build a CVE from an OSV record. Returns (cve, fixed_version)."""
    aliases = vuln.get("aliases", [])
    cve_id = next((a for a in aliases if a.startswith("CVE-")), vuln.get("id", "UNKNOWN"))

    score, vector = 0.0, ""
    for sev in vuln.get("severity", []):
        if sev.get("type", "").startswith("CVSS_V3") and sev.get("score", "").startswith("CVSS:"):
            vector = sev["score"]
            score = base_score(vector)
            break

    fixed = ""
    for aff in vuln.get("affected", []):
        for rng in aff.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    fixed = event["fixed"]     # last fixed wins (newest)
    cve = CVE(
        id=cve_id,
        description=vuln.get("summary") or vuln.get("details", "")[:200],
        published=(vuln.get("published", "") or "")[:10],
        score=score,
        severity=severity_of(score),
        vector=vector,
        cvss_version="3.1" if vector.startswith("CVSS:3.1") else ("3.0" if vector else ""),
    )
    return cve, fixed


class OSVClient:
    def __init__(self, workers: int = 8) -> None:
        self.workers = workers

    def _query_one(self, pkg: Package) -> list[Finding]:
        ecosystem, name, version = pkg
        body = json.dumps({"package": {"name": name, "ecosystem": ecosystem},
                           "version": version}).encode()
        req = urllib.request.Request(QUERY_URL, data=body,
                                     headers={"Content-Type": "application/json",
                                              "User-Agent": "cvault/0.1"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                data = json.load(r)
        except Exception as e:
            raise OSVError(f"{name}@{version}: {e}") from e

        out: list[Finding] = []
        for vuln in data.get("vulns", []):
            cve, fixed = _cve_from_osv(vuln)
            out.append(Finding(ecosystem, name, version, cve,
                               osv_id=vuln.get("id", ""), fixed_version=fixed))
        return out

    def scan(self, packages: list[Package]) -> tuple[list[Finding], list[str]]:
        """Query every package in parallel. Returns (findings, errors)."""
        findings: list[Finding] = []
        errors: list[str] = []
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            for result in pool.map(self._safe_query, packages):
                ok, payload = result
                if ok:
                    findings.extend(payload)
                else:
                    errors.append(payload)
        return findings, errors

    def _safe_query(self, pkg: Package):
        try:
            return True, self._query_one(pkg)
        except OSVError as e:
            return False, str(e)


def _ver_key(v: str) -> tuple:
    """A rough version sort key: split on dots, numeric parts compared as ints."""
    parts = []
    for p in re.split(r"[.\-]", v):
        parts.append((0, int(p)) if p.isdigit() else (1, p))
    return tuple(parts)


def dedup_findings(findings: list["Finding"]) -> list["Finding"]:
    """Collapse duplicate (package, version, CVE) findings.

    OSV lists a vulnerability once per affected branch, so the same CVE can appear
    with several "fixed" versions. We keep one finding per CVE and choose the nearest
    upgrade: the lowest fixed version that is still above the installed one.
    """
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for f in findings:
        groups.setdefault((f.ecosystem, f.package, f.version, f.cve.id), []).append(f)

    out: list[Finding] = []
    for (_eco, _pkg, version, _cid), items in groups.items():
        best = items[0]
        fixes = sorted({f.fixed_version for f in items if f.fixed_version}, key=_ver_key)
        # nearest upgrade above the installed version, else the highest known fix
        nearest = next((v for v in fixes if _ver_key(v) > _ver_key(version)), fixes[-1] if fixes else "")
        best.fixed_version = nearest
        out.append(best)
    return out
