from __future__ import annotations

import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from .audit_context import Ctx, new_result
from .discovery import AUDITORS
from .finding_model import SEVERITIES, _SEV_RANK, sev_ge
from .identity_constants import __tool__, __version__
from .scoring import score_findings
from .secret_masking import mk
from .ui_primitives import progress_bar, stamp


def run_audit(targets: List[Tuple[str, str]], root: Optional[str] = None,
              live: bool = False) -> Dict[str, Any]:
    ctx = Ctx(root)
    results: List[Dict[str, Any]] = []
    t0 = time.time()
    for i, (srv, path) in enumerate(targets, 1):
        if live:
            sys.stdout.write("\r" + progress_bar(i - 1, len(targets), label=os.path.basename(path)[:30]))
            sys.stdout.flush()
        fn = AUDITORS.get(srv)
        if fn is None:
            continue
        try:
            results.append(fn(path, ctx))
        except Exception as e:  # never crash a batch on one bad file
            r = new_result(srv, path)
            r["errors"].append(f"internal error: {e}")
            r["findings"].append(mk("GEN-003", path, 0, f"auditor error: {e}"))
            results.append(r)
    if live and targets:
        sys.stdout.write("\r" + progress_bar(len(targets), len(targets), label="done") + "\n")
    findings = [f for r in results for f in r["findings"]]
    if results:
        findings.append(mk("GEN-004", "(environment)", 0, f"{len(results)} DHCP/RA config(s) audited"))
    findings.sort(key=lambda f: (-_SEV_RANK[f["severity"]], f["rule"], f["file"], f["line"]))
    score, grade = score_findings(findings)
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    return {
        "tool": __tool__, "version": __version__, "generated": stamp(utc=True) + " UTC",
        "root": root or "", "elapsed": round(time.time() - t0, 3),
        "targets": [{"server": s, "file": p} for s, p in targets],
        "results": results, "findings": findings,
        "score": score, "grade": grade, "counts": counts,
    }


def filter_findings(findings: List[Dict[str, Any]], min_sev: str) -> List[Dict[str, Any]]:
    return [f for f in findings if sev_ge(f["severity"], min_sev)]


def fail_triggered(report: Dict[str, Any], fail_on: str) -> bool:
    if not fail_on or fail_on == "none":
        return False
    return any(sev_ge(f["severity"], fail_on) for f in report["findings"])
