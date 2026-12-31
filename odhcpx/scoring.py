from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .colour_design_system import C
from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# SCORING / GRADING
# ═══════════════════════════════════════════════════════════════


def score_findings(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    """100-point score: full penalty for first hit of a rule, 1/3 for repeats (capped)."""
    pen = 0.0
    per_rule: Dict[str, int] = {}
    for f in findings:
        n = per_rule.get(f["rule"], 0)
        p = _SEV_PENALTY.get(f["severity"], 0)
        pen += p if n == 0 else min(p / 3.0, 4)
        per_rule[f["rule"]] = n + 1
    score = max(0, int(round(100 - pen)))
    return score, letter(score)


def letter(score: float) -> str:
    if score >= 97: return "A+"
    if score >= 90: return "A"
    if score >= 80: return "B"
    if score >= 70: return "C"
    if score >= 60: return "D"
    return "F"


def grade_color(g: str) -> str:
    return C.GREEN if g.startswith("A") else C.YELLOW if g in ("B", "C") else C.RED
