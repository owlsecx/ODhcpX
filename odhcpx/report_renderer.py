from __future__ import annotations

from .accepted import accepted_text
import os
from typing import Any, Dict, List

from .audit_engine import filter_findings
from .colour_design_system import C, color
from .finding_model import SEVERITIES, _SEV_RANK, SERVERS, sev_label
from .scoring import grade_color
from .ui_primitives import ok, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════


def score_bar(score: float, width: int = 20) -> str:
    filled = int(width * max(0, min(100, score)) / 100)
    clr = C.GREEN if score >= 90 else C.YELLOW if score >= 70 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)


def render_summary(report: Dict[str, Any]) -> None:
    section("Summary")
    g = report["grade"]
    print(f"  {color('Grade', C.BOLD)}  {color(g, grade_color(g) + C.BOLD)}   "
          f"{score_bar(report['score'])} {report['score']}/100")
    c = report["counts"]
    print("  " + "  ".join(f"{sev_label(s)} {c.get(s, 0)}" for s in SEVERITIES))
    rows = []
    for r in report["results"]:
        fs = r["findings"]
        worst = max((f["severity"] for f in fs), key=lambda s: _SEV_RANK[s], default="info")
        st = ", ".join(f"{k}={v}" for k, v in list(r["stats"].items())[:4])
        rows.append([SERVERS.get(r["server"], r["server"]), r["file"], str(len(fs)),
                     sev_label(worst) if fs else color("clean", C.GREEN), st])
    if rows:
        print()
        table(["Server", "File", "#", "Worst", "Stats"], rows, max_col=44)
    errs = [(r["file"], e) for r in report["results"] for e in r["errors"]]
    if errs:
        print()
        for f, e in errs[:10]:
            warn(f"{os.path.basename(f)}: {e}")


def render_findings(report: Dict[str, Any], min_sev: str = "info", show_fix: bool = True) -> None:
    fs = filter_findings(report["findings"], min_sev)
    section(f"Findings ({len(fs)} ≥ {min_sev})")
    if not fs:
        ok("No findings at or above the selected severity.")
        return
    for f in fs:
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        print(f"  {sev_label(f['severity'])} {color(f['rule'], C.CYAN)}  {color(f['title'], C.WHITE + C.BOLD)}")
        print(f"      {color(loc, C.DIM)}   {color(f['cwe'], C.MAGENTA)} · {color('ATT&CK ' + f['mitre'], C.MAGENTA)}")
        if f["evidence"]:
            print(f"      {color('»', C.YELLOW)} {f['evidence']}")
        if show_fix:
            wrap_print("fix: " + f["fix"], indent=6, clr=C.GREEN)
    print()


def top_actions(report: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen, out = set(), []
    for f in report["findings"]:
        if f["severity"] in ("info",) or f["rule"] in seen:
            continue
        seen.add(f["rule"]); out.append(f)
        if len(out) >= n:
            break
    return out


def render_report(report: Dict[str, Any], min_sev: str = "info", show_fix: bool = True) -> None:
    print_header(f"ODhcpX report — {len(report['results'])} file(s)")
    render_summary(report)
    render_findings(report, min_sev, show_fix)
    acts = top_actions(report)
    if acts:
        section("Top remediation actions")
        for i, f in enumerate(acts, 1):
            print(f"  {color(str(i) + '.', C.GREEN)} {color(f['rule'], C.CYAN)} {f['fix']}")
    print(accepted_text(report), end="")
