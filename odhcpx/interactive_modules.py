from __future__ import annotations

from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .recognise import why_unknown
from .presence import denied_notes
from .accepted import load_accepted
from .accepted import apply_accepted
from .presence import path_is_dir, path_is_file
import os
from pathlib import Path
from typing import Any, Dict, Optional

from .audit_engine import run_audit
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .discovery import discover
from .export_helpers import offer_clipboard, offer_export, offer_save
from .finding_model import SERVERS, SEVERITIES
from .hardened_templates import TEMPLATES
from .identity_constants import __author__, __version__, __website__
from .report_renderer import render_report
from .rule_catalog import RULES
from .rule_views import explain_rule, render_rules
from .self_test import run_demo
from .ui_primitives import (
    ask, err, hint, info, ok, print_header, section, spinner_run, table, warn, wrap_print,
)

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {}


def _ask_path(prompt: str, must_dir: bool = False) -> Optional[str]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered."); return None
    p = Path(raw).expanduser()
    if must_dir and not path_is_dir(p):
        err(f"Not a directory: {p}"); return None
    if not must_dir and not path_is_file(p):
        err(f"Not a file: {p}"); return None
    return str(p)


def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    for note in denied_notes():
        warn(note)
    return dict(rep, min_severity=CONFIG.get("min_severity", "info"))


def _present(report: Dict[str, Any]) -> None:
    report = _without_accepted(report)
    _LAST["report"] = report
    render_report(report, CONFIG.get("min_severity", "info"), bool(CONFIG.get("show_fix", True)))
    offer_export(report, CONFIG.get("min_severity", "info"))


def _audit_single(server: str, title: str) -> None:
    print_header(title)
    path = _ask_path(f"Path to {SERVERS[server]} config")
    if not path:
        return
    why = why_unknown(path)
    if why:
        err(f"Not graded: {path} ({why})")
        return
    root = ask("Offline root for referenced paths (blank = live /)", "")
    report = spinner_run(lambda: run_audit([(server, path)], root=root or None), "auditing")
    _present(report)


def module_dhcpd() -> None:
    _audit_single("dhcpd", "Audit ISC dhcpd.conf")


def module_kea() -> None:
    _audit_single("kea", "Audit ISC Kea JSON (dhcp4/dhcp6/ctrl-agent/ddns)")


def module_dnsmasq() -> None:
    _audit_single("dnsmasq", "Audit dnsmasq DHCP configuration")


def module_radvd() -> None:
    _audit_single("radvd", "Audit radvd.conf (IPv6 Router Advertisements)")


def _audit_root(root: str) -> None:
    found = spinner_run(lambda: discover(root, int(CONFIG.get("max_depth", 6))), "discovering")
    if not found:
        warn(f"No dhcpd / Kea / dnsmasq / radvd configuration found under {root}")
        return
    section(f"Discovered {len(found)} file(s)")
    table(["Server", "Path"], [[SERVERS[s], p] for s, p in found], max_col=70)
    print()
    report = run_audit(found, root=None if root == "/" else root, live=True)
    _present(report)


def module_discover() -> None:
    print_header("Auto-discover under a root directory")
    hint("Use a mounted image / extracted rootfs / backup (e.g. /mnt/image).")
    root = _ask_path("Root directory", must_dir=True)
    if root:
        _audit_root(root)


def module_scan() -> None:
    print_header("Scan this system (read-only)")
    _audit_root("/")


def module_rules() -> None:
    print_header("Rule catalog")
    print(f"  {color('[0]', C.GREEN)}  all")
    keys = list(SERVERS)
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {SERVERS[k]}")
    ch = ask("Filter", "0")
    srv = keys[int(ch) - 1] if ch.isdigit() and 1 <= int(ch) <= len(keys) else None
    print()
    render_rules(srv)


def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule id (e.g. DHCPD-016)").upper()
    txt = explain_rule(rid)
    if txt is None:
        err(f"Unknown rule '{rid}'.")
        return
    print()
    for ln in txt.splitlines():
        print("  " + ln)


def module_templates() -> None:
    print_header("Hardened configuration templates")
    names = list(TEMPLATES)
    for i, n in enumerate(names, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {n:<10} {color(TEMPLATES[n][0], C.DIM)}")
    ch = ask("Template", "1")
    if not (ch.isdigit() and 1 <= int(ch) <= len(names)):
        err("Invalid choice."); return
    name = names[int(ch) - 1]
    body = TEMPLATES[name][1]
    print()
    print(color(body, C.WHITE))
    offer_save(body, os.path.basename(TEMPLATES[name][0]) + ".hardened")
    offer_clipboard(body)


def module_last() -> None:
    rep = _LAST.get("report")
    if not rep:
        warn("No audit has been run in this session yet.")
        return
    render_report(rep, CONFIG.get("min_severity", "info"), bool(CONFIG.get("show_fix", True)))
    offer_export(rep, CONFIG.get("min_severity", "info"))


def module_demo() -> None:
    run_demo(verbose=True)


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of ODhcpX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "odhcpx-comparison.html")


def module_settings() -> None:
    print_header("Settings")
    info(f"Stored in {_CONFIG_FILE}")
    print()
    keys = list(_DEFAULT_CONFIG)
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k:<15} = {color(str(CONFIG[k]), C.CYAN)}")
    print()
    ch = ask("Setting to change (blank = back)")
    if not ch:
        return
    if not (ch.isdigit() and 1 <= int(ch) <= len(keys)):
        err("Invalid choice."); return
    k = keys[int(ch) - 1]
    cur = CONFIG[k]
    raw = ask(f"New value for {k}", str(cur))
    try:
        if isinstance(cur, bool):
            val: Any = raw.lower() in ("1", "true", "yes", "y", "on")
        elif isinstance(cur, int):
            val = int(raw)
        else:
            val = raw
        if k in ("min_severity", "fail_on") and val not in SEVERITIES + ["none"]:
            raise ValueError(f"must be one of {', '.join(SEVERITIES)} or none")
    except ValueError as e:
        err(f"Invalid value: {e}"); return
    CONFIG[k] = val
    if save_config(CONFIG):
        ok(f"{k} = {val}")


def module_about() -> None:
    print_header("About ODhcpX")
    wrap_print("ODhcpX audits DHCP and IPv6 Router-Advertisement server configurations offline: "
               "ISC dhcpd, ISC Kea (DHCPv4/v6, Control Agent, D2), dnsmasq in DHCP mode and radvd. "
               "It detects rogue-DHCP / rogue-RA enabling misconfigurations, unsafe hooks and "
               "scripts, unauthenticated control channels, weak TSIG/OMAPI keys and dangerous "
               "file placement, mapping each finding to CWE and MITRE ATT&CK (T1557 / T1557.003).",
               indent=4, clr=C.WHITE)
    print()
    table(["Field", "Value"], [["Version", f"{__version__} — Professional Edition"],
                               ["Author", __author__], ["Website", __website__],
                               ["License", "GPL-3.0"], ["Rules", str(len(RULES))],
                               ["Config", str(_CONFIG_FILE)], ["Mode", "read-only, stdlib only"]])
