from __future__ import annotations

from .recognise import why_unknown
from .presence import denied_notes
from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import apply_accepted
from .accepted import load_accepted
from .colour_design_system import _strip_ansi
import io
import contextlib
from .presence import path_is_dir, path_is_file
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from .audit_engine import fail_triggered, run_audit
from .banner import banner
from .colour_design_system import no_color, set_no_color
from .discovery import discover
from .finding_model import SEVERITIES
from .hardened_templates import TEMPLATES, render_template
from .identity_constants import __version__
from .report_exporters import EXPORTERS
from .report_renderer import render_report
from .rule_catalog import RULES, rule_meta
from .rule_views import explain_rule, list_rules_text, render_rules
from .self_test import run_demo
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  ODhcpX --dhcpd /etc/dhcp/dhcpd.conf               audit ISC dhcpd
  ODhcpX --kea /etc/kea/kea-dhcp4.conf --kea /etc/kea/kea-ctrl-agent.conf
  ODhcpX --dnsmasq /etc/dnsmasq.conf --radvd /etc/radvd.conf
  ODhcpX --root /mnt/rootfs --format sarif -o odhcpx.sarif
  ODhcpX --scan --min-severity medium --fail-on high   (exit 2 on hit)
  ODhcpX --list-rules | ODhcpX --explain KEA-023
  ODhcpX --template radvd > radvd.conf.hardened
  ODhcpX --root /mnt/image -o report.html --accept accepted.json
  ODhcpX --root /mnt/image --baseline old.json        what is new, what was resolved

  ODhcpX --demo                                       self-test (exit 3 on miss)
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] wrote {p}", file=sys.stderr)
        except OSError as e:
            print(f"[-] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="ODhcpX",
        description="ODhcpX — offline DHCP / IPv6-RA server configuration auditor "
                    "(ISC dhcpd, ISC Kea, dnsmasq, radvd). Read-only.",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_argument_group("targets")
    g.add_argument("--dhcpd", action="append", default=[], metavar="FILE", help="ISC dhcpd.conf")
    g.add_argument("--kea", action="append", default=[], metavar="FILE", help="Kea JSON config")
    g.add_argument("--dnsmasq", action="append", default=[], metavar="FILE", help="dnsmasq.conf")
    g.add_argument("--radvd", action="append", default=[], metavar="FILE", help="radvd.conf")
    g.add_argument("--root", metavar="DIR", help="auto-discover configs below DIR (offline image); "
                                                "also maps absolute in-config paths onto DIR")
    g.add_argument("--scan", action="store_true", help="auto-discover on this system (/)")
    o = ap.add_argument_group("output")
    o.add_argument("--format", "-f", choices=list(EXPORTERS) + ["console"])
    o.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    o.add_argument("--min-severity", choices=SEVERITIES, default=None)
    o.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    o.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    o.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    o.add_argument("--fail-on", choices=SEVERITIES + ["none"], default=None,
                   help="exit 2 if any finding at/above this severity")
    o.add_argument("--score", action="store_true", help="print score/grade only")
    o.add_argument("--no-fix", action="store_true", help="hide remediation in console output")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    i = ap.add_argument_group("knowledge")
    i.add_argument("--list-rules", action="store_true")
    i.add_argument("--explain", metavar="RULE")
    i.add_argument("--template", choices=list(TEMPLATES) + ["all"], help="print hardened template")
    i.add_argument("--demo", action="store_true", help="run self-test with temp weak/hardened sets")
    ap.add_argument("--version", action="version", version=f"ODhcpX {__version__} — Professional Edition")
    return ap


def cli_main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.no_color:
        set_no_color(True)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = args.format or (by_name if by_name in EXPORTERS else "console")
    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, "txt" if fmt == "console" else fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    if args.list_rules:
        if args.format == "json":
            return _emit(json.dumps([rule_meta(r) for r in RULES], indent=2), args.output)
        if no_color() or args.output:
            return _emit(list_rules_text(), args.output)
        render_rules(); return 0
    if args.explain:
        txt = explain_rule(args.explain)
        if txt is None:
            print(f"[-] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(render_template(args.template) or "", args.output)
    if args.demo:
        if not args.output:
            return run_demo(verbose=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(verbose=True)
        return _emit(_strip_ansi(buf.getvalue()), args.output) or rc
    targets: List[Tuple[str, str]] = []
    for srv in ("dhcpd", "kea", "dnsmasq", "radvd"):
        for f in getattr(args, srv):
            if not path_is_file(Path(f)):
                print(f"[-] not a file: {f}", file=sys.stderr)
                return 1
            targets.append((srv, f))
    root: Optional[str] = None
    if args.root:
        if not path_is_dir(Path(args.root)):
            print(f"[-] not a directory: {args.root}", file=sys.stderr)
            return 1
        root = args.root
        if not targets:
            targets = discover(root, int(CONFIG.get("max_depth", 6)))
    if args.scan:
        targets += [t for t in discover("/", int(CONFIG.get("max_depth", 6))) if t not in targets]
    if not targets:
        if args.root or args.scan:
            print("[!] no DHCP/RA server configuration found", file=sys.stderr)
            return 0
        build_parser().print_help()
        return 1
    named = set(args.dhcpd + args.kea + args.dnsmasq + args.radvd)
    skipped = [(p, why) for _, p in targets for why in [why_unknown(p)] if why]
    for p, why in skipped:
        print(("[ERROR] " if p in named else "[!] skipped, ") + f"not graded: {p} ({why})", file=sys.stderr)
    targets = [t for t in targets if t[1] not in dict(skipped)]
    if not targets:
        return 1
    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    report = run_audit(targets, root=root)
    if accepted:
        report = apply_accepted(report, accepted)
    report.update(min_severity=min_sev, notes=denied_notes())
    for note in report["notes"]:
        print(f"[!] {note}", file=sys.stderr)
    if args.baseline:
        try:
            diff = compare_reports(read_report(args.baseline), report)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, "txt" if fmt == "console" else fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    if args.score:
        _emit(f"{report['score']}/100 {report['grade']}  " +
              " ".join(f"{k}={v}" for k, v in report["counts"].items()), args.output)
    elif fmt == "console" and not args.output:
        if not no_color():
            banner()
        render_report(report, min_sev, not args.no_fix)
    else:
        rc = _emit(EXPORTERS["txt" if fmt == "console" else fmt][0](report, min_sev), args.output)
        if rc:
            return rc
    if fail_triggered(report, fail_on):
        print(f"[!] findings at or above '{fail_on}' — exit 2", file=sys.stderr)
        return 2
    return 1 if any(p in named for p, _ in skipped) else 0
