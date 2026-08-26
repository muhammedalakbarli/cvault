"""CVSS v3.0/3.1 base score calculator.

OSV.dev gives us the CVSS vector string but not always the numeric score. The base
score is a deterministic function of the vector, so we compute it here instead of
making an extra API call. Formula from the official FIRST CVSS v3.1 specification.
"""
from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}   # scope unchanged
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}    # scope changed


def _roundup(x: float) -> float:
    """CVSS-specific round-up to one decimal place."""
    i = round(x * 100000)
    if i % 10000 == 0:
        return i / 100000
    return (math.floor(i / 10000) + 1) / 10


def base_score(vector: str) -> float:
    """Return the CVSS base score (0.0-10.0) for a vector string, or 0.0 if unparseable."""
    try:
        parts = dict(p.split(":") for p in vector.split("/") if ":" in p)
    except ValueError:
        return 0.0
    try:
        av, ac, ui = _AV[parts["AV"]], _AC[parts["AC"]], _UI[parts["UI"]]
        scope_changed = parts["S"] == "C"
        pr = (_PR_C if scope_changed else _PR_U)[parts["PR"]]
        c, i, a = _CIA[parts["C"]], _CIA[parts["I"]], _CIA[parts["A"]]
    except KeyError:
        return 0.0

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10))
    return _roundup(min(impact + exploitability, 10))


def severity_of(score: float) -> str:
    """Map a base score to a severity label (CVSS v3 qualitative rating)."""
    if score == 0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"
