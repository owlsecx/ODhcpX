from __future__ import annotations

import textwrap
from typing import Optional

from .colour_design_system import C, color
from .finding_model import SERVERS, sev_label
from .rule_catalog import RULES, rule_meta
from .ui_primitives import info, table

# ═══════════════════════════════════════════════════════════════
# RULE CATALOG VIEWS
# ═══════════════════════════════════════════════════════════════


def list_rules_text(server: Optional[str] = None) -> str:
    L = []
    for rid, r in RULES.items():
        if server and r[0] != server:
            continue
        L.append(f"{rid:<10} {r[1]:<8} {r[3]:<9} {r[4]:<10} {r[2]}")
    return "\n".join(L)


def render_rules(server: Optional[str] = None) -> None:
    rows = [[color(rid, C.CYAN), sev_label(r[1]), r[3], r[4], r[2]]
            for rid, r in RULES.items() if not server or r[0] == server]
    table(["Rule", "Severity", "CWE", "ATT&CK", "Title"], rows, max_col=60)
    print()
    info(f"{len(rows)} rule(s)")


def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if rid not in RULES:
        return None
    m = rule_meta(rid)
    return "\n".join([
        f"{rid} — {m['title']}",
        f"Server   : {SERVERS.get(m['server'], m['server'])}",
        f"Severity : {m['severity']}",
        f"CWE      : {m['cwe']}  (https://cwe.mitre.org/data/definitions/{m['cwe'].split('-')[-1]}.html)",
        f"ATT&CK   : {m['mitre']}  (https://attack.mitre.org/techniques/{m['mitre'].replace('.', '/')}/)",
        "", "Why it matters:", textwrap.fill(m["description"], 78, initial_indent="  ", subsequent_indent="  "),
        "", "Remediation:", textwrap.fill(m["fix"], 78, initial_indent="  ", subsequent_indent="  "),
    ])
