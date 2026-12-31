from __future__ import annotations

from .accepted import accepted_text
from .html_report import report_to_html
import csv
import io
import json
import re
from pathlib import Path
from typing import Any, Dict

from .audit_engine import filter_findings
from .finding_model import SERVERS, _SARIF_LEVEL
from .identity_constants import __tool__, __version__, __website__
from .rule_catalog import rule_meta

# ═══════════════════════════════════════════════════════════════
# EXPORTS — TXT / MD / JSON / CSV / SARIF
# ═══════════════════════════════════════════════════════════════


def report_to_txt(report: Dict[str, Any], min_sev: str = "info") -> str:
    fs = filter_findings(report["findings"], min_sev)
    L = [f"ODhcpX v{__version__} — DHCP / IPv6-RA configuration audit",
         f"Generated : {report['generated']}", f"Root      : {report['root'] or '-'}",
         f"Score     : {report['score']}/100  Grade {report['grade']}",
         "Counts    : " + ", ".join(f"{k}={v}" for k, v in report["counts"].items()), "",
         "Files:"]
    for r in report["results"]:
        L.append(f"  [{r['server']}] {r['file']}  findings={len(r['findings'])}")
        for e in r["errors"]:
            L.append(f"      ! {e}")
    L += ["", f"Findings (>= {min_sev}): {len(fs)}", "=" * 70]
    for f in fs:
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        L += [f"[{f['severity'].upper()}] {f['rule']} {f['title']}",
              f"  Location : {loc}", f"  Mapping  : {f['cwe']} | MITRE ATT&CK {f['mitre']}",
              f"  Evidence : {f['evidence']}", f"  Detail   : {f['detail']}",
              f"  Fix      : {f['fix']}", ""]
    return "\n".join(L) + "\n" + accepted_text(report)


def _md_esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def report_to_md(report: Dict[str, Any], min_sev: str = "info") -> str:
    fs = filter_findings(report["findings"], min_sev)
    L = ["# ODhcpX — DHCP / IPv6-RA Configuration Audit", "",
         f"- **Generated:** {report['generated']}", f"- **Score:** {report['score']}/100 (**{report['grade']}**)",
         "- **Counts:** " + ", ".join(f"{k} {v}" for k, v in report["counts"].items()), "",
         "## Files", "", "| Server | File | Findings |", "|---|---|---|"]
    for r in report["results"]:
        L.append(f"| {SERVERS.get(r['server'], r['server'])} | `{_md_esc(r['file'])}` | {len(r['findings'])} |")
    L += ["", "## Findings", "", "| Severity | Rule | Title | Location | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
    for f in fs:
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        L.append(f"| {f['severity']} | {f['rule']} | {_md_esc(f['title'])} | `{_md_esc(loc)}` | {f['cwe']} | {f['mitre']} |")
    L += ["", "## Details", ""]
    for f in fs:
        L += [f"### {f['rule']} — {f['title']}", "", f"*Severity:* {f['severity']}  ",
              f"*Evidence:* `{_md_esc(f['evidence'])}`  ", "", f["detail"], "", f"**Fix:** {f['fix']}", ""]
    return "\n".join(L) + "\n" + accepted_text(report, "md")


def report_to_json(report: Dict[str, Any], min_sev: str = "info") -> str:
    out = dict(report)
    out["findings"] = filter_findings(report["findings"], min_sev)
    out["results"] = [{k: v for k, v in r.items() if k != "findings"} for r in report["results"]]
    return json.dumps(out, indent=2, default=str)


def report_to_csv(report: Dict[str, Any], min_sev: str = "info") -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = ["severity", "rule", "server", "title", "file", "line", "cwe", "mitre", "evidence", "fix"]
    w.writerow(cols)
    for f in filter_findings(report["findings"], min_sev):
        w.writerow([f[c] for c in cols])
    return buf.getvalue()


_SEC_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def report_to_sarif(report: Dict[str, Any], min_sev: str = "info") -> str:
    fs = filter_findings(report["findings"], min_sev)
    used = sorted({f["rule"] for f in fs})
    rules = []
    for rid in used:
        m = rule_meta(rid)
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", m["title"].title())[:60],
            "shortDescription": {"text": m["title"]},
            "fullDescription": {"text": m["description"]},
            "help": {"text": m["fix"], "markdown": f"**Remediation:** {m['fix']}"},
            "defaultConfiguration": {"level": _SARIF_LEVEL[m["severity"]]},
            "properties": {"tags": ["security", m["server"], m["cwe"], m["mitre"]],
                           "security-severity": _SEC_SCORE[m["severity"]], "cwe": m["cwe"],
                           "mitre-attack": m["mitre"]},
        })
    idx = {r: i for i, r in enumerate(used)}
    results = []
    for f in fs:
        loc: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": Path(f["file"]).as_posix()
                                                                         if f["file"].startswith("/") or "(" not in f["file"] else "environment"}}}
        if f["line"]:
            loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
        results.append({
            "ruleId": f["rule"], "ruleIndex": idx[f["rule"]], "level": _SARIF_LEVEL[f["severity"]],
            "message": {"text": f"{f['title']}: {f['evidence']}"},
            "locations": [loc],
            "properties": {"severity": f["severity"], "cwe": f["cwe"], "mitre": f["mitre"]},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": __tool__, "version": __version__,
                                      "informationUri": f"https://{__website__}", "rules": rules}},
                  "results": results,
                  "properties": {"score": report["score"], "grade": report["grade"]}}],
    }
    return json.dumps(sarif, indent=2)


EXPORTERS = {"txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"), "json": (report_to_json, ".json"),
             "csv": (report_to_csv, ".csv"), "sarif": (report_to_sarif, ".sarif"),
    "html": (report_to_html, ".html"),
}
