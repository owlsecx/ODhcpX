from __future__ import annotations

from .presence import path_entries, path_is_file
import ipaddress
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .audit_context import Ctx, new_result
from .network_helpers import (
    file_checks, human_secs, ip_or_none, is_external_ip, parse_duration,
    range_size, read_text, resolve, unsafe_location,
)
from .secret_masking import mk

# ═══════════════════════════════════════════════════════════════
# DNSMASQ AUDITOR (DHCP mode)
# ═══════════════════════════════════════════════════════════════


def parse_dnsmasq(text: str, file: str) -> List[Tuple[str, str, int, str]]:
    """Return [(key, value, line, file)] for every directive."""
    out: List[Tuple[str, str, int, str]] = []
    for i, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        k, sep, v = ln.partition("=")
        out.append((k.strip().lower(), v.strip() if sep else "", i, file))
    return out


def _dnsmasq_load(path: Path, ctx: Ctx, depth: int, res: Dict[str, Any]) -> List[Tuple[str, str, int, str]]:
    text, why = read_text(path)
    if text is None:
        res["errors"].append(f"{path}: {why}")
        res["findings"].append(mk("GEN-003", str(path), 0, why))
        return []
    has_secret = bool(re.search(r"(?im)^\s*(auth-sec-servers|dhcp-option.*password|tftp.*pass)", text))
    res["findings"].extend(file_checks(path, text, has_secret))
    items = parse_dnsmasq(text, str(path))
    if depth >= ctx.max_depth:
        return items
    out: List[Tuple[str, str, int, str]] = []
    for it in items:
        out.append(it)
        k, v, line, f = it
        if k == "conf-file" and v:
            inc = resolve(v, ctx.root, str(path.parent))
            res["includes"].append(str(inc))
            out.extend(_dnsmasq_load(inc, ctx, depth + 1, res))
        elif k == "conf-dir" and v:
            parts = v.split(",")
            d = resolve(parts[0], ctx.root, str(path.parent))
            filt = [x.strip() for x in parts[1:]]
            exts = [x[1:] for x in filt if x.startswith("*")]
            excl = [x for x in filt if not x.startswith("*")]
            try:
                files = sorted(x for x in path_entries(d) if path_is_file(x))
            except OSError:
                files = []
            for fp in files:
                nm = fp.name
                if nm.startswith(".") or nm.endswith("~") or (nm.startswith("#") and nm.endswith("#")):
                    continue
                if exts and not any(nm.endswith(e) for e in exts):
                    continue
                if any(nm.endswith(e) for e in excl):
                    continue
                res["includes"].append(str(fp))
                out.extend(_dnsmasq_load(fp, ctx, depth + 1, res))
    return out


_DNSM_RANGE_KEYWORDS = {"static", "proxy", "ra-only", "ra-names", "ra-stateless", "slaac",
                        "ra-advrouter", "off-link", "constructor"}


def _dnsmasq_range(v: str) -> Dict[str, Any]:
    """Parse a dhcp-range value into start/end/mask/lease."""
    parts = [p.strip() for p in v.split(",") if p.strip()]
    parts = [p for p in parts if not re.match(r"(?i)^(set|tag):", p)]
    ips = [ip_or_none(p) for p in parts if ip_or_none(p) is not None]
    rest = [p for p in parts if ip_or_none(p) is None]
    out: Dict[str, Any] = {"start": None, "end": None, "mask": None, "lease": None, "prefix": None}
    if ips:
        out["start"] = ips[0]
        for x in ips[1:]:
            if x.version == 4 and str(x).startswith("255."):
                out["mask"] = str(x)
            elif out["end"] is None and x.version == ips[0].version:
                out["end"] = x
    for r in rest:
        if r.lower() in _DNSM_RANGE_KEYWORDS:
            continue
        if re.fullmatch(r"\d{1,3}", r) and out["start"] is not None and out["start"].version == 6:
            out["prefix"] = int(r); continue
        d = parse_duration(r)
        if d is not None:
            out["lease"] = d
    return out


def _dnsmasq_option(v: str) -> Tuple[str, List[str]]:
    """Return (option code/name, values) from a dhcp-option value."""
    parts = [p.strip() for p in v.split(",")]
    while parts and re.match(r"(?i)^(set|tag|encap|vi-encap|vendor):", parts[0]):
        parts.pop(0)
    while parts and re.match(r"(?i)^(net|tag):", parts[0]):
        parts.pop(0)
    if not parts:
        return "", []
    code = parts[0].lower()
    if code.startswith("option:"):
        code = code[7:]
    elif code.startswith("option6:"):
        code = "6:" + code[8:]
    return code, parts[1:]


def audit_dnsmasq(path: str, ctx: Ctx) -> Dict[str, Any]:
    res = new_result("dnsmasq", path)
    items = _dnsmasq_load(Path(path), ctx, 0, res)
    if not items and res["errors"]:
        return res
    F = res["findings"]
    by: Dict[str, List[Tuple[str, str, int, str]]] = {}
    for it in items:
        by.setdefault(it[0], []).append(it)

    def has(k: str) -> bool:
        return k in by

    ranges = by.get("dhcp-range", [])
    dhcp_on = bool(ranges or has("dhcp-host") or has("dhcp-boot"))
    res["stats"] = {"directives": len(items), "dhcp-ranges": len(ranges),
                    "includes": len(res["includes"]), "dhcp": dhcp_on}
    bound = has("interface") or has("listen-address") or has("except-interface")
    if has("user") and by["user"][-1][1].strip() == "root":
        u = by["user"][-1]
        F.append(mk("DNSM-017", u[3], u[2], "user=root"))
    for k in ("conf-file", "conf-dir"):
        for _, v, line, f in by.get(k, []):
            target = v.split(",")[0]
            bad, why = unsafe_location(target, ctx.root, str(Path(f).parent))
            if bad and why != "relative path":
                F.append(mk("DNSM-015", f, line, f"{k}={v} — {why}"))
    if has("enable-ra"):
        e = by["enable-ra"][0]
        F.append(mk("DNSM-019", e[3], e[2], "enable-ra"))
    if not dhcp_on:
        return res
    if not bound:
        F.append(mk("DNSM-001", path, 0, "(no interface=/listen-address=/except-interface=)"))
    if not has("no-dhcp-interface") and (not bound or len(by.get("interface", [])) > 1
                                         or has("listen-address")):
        F.append(mk("DNSM-002", path, 0, f"interfaces: {', '.join(v for _, v, _, _ in by.get('interface', [])) or 'all'}"))
    if not has("dhcp-authoritative"):
        F.append(mk("DNSM-003", path, 0, "(dhcp-authoritative not set)"))
    elif not bound:
        a = by["dhcp-authoritative"][0]
        F.append(mk("DNSM-004", a[3], a[2], "dhcp-authoritative without interface binding"))
    # options
    routers: List[Tuple[Any, Tuple[str, str, int, str]]] = []
    dns: List[Any] = []
    for it in by.get("dhcp-option", []) + by.get("dhcp-option-force", []):
        code, vals = _dnsmasq_option(it[1])
        if code in ("3", "router"):
            for v in vals:
                ip = ip_or_none(v)
                if ip is not None:
                    routers.append((ip, it))
        elif code in ("6", "dns-server", "6:23", "6:dns-server"):
            for v in vals:
                ip = ip_or_none(v)
                if ip is not None:
                    dns.append(ip)
                    if is_external_ip(ip):
                        F.append(mk("DNSM-009", it[3], it[2], f"{it[0]}={it[1]}"))
        elif code in ("252", "wpad"):
            F.append(mk("DNSM-010", it[3], it[2], f"{it[0]}={it[1]}"))
    # ranges
    nets: List[Any] = []
    for it in ranges:
        r = _dnsmasq_range(it[1])
        lo, hi = r["start"], r["end"]
        if lo is None:
            continue
        hi = hi or lo
        if lo.version == 4:
            mask = r["mask"] or "255.255.255.0"
            try:
                nets.append(ipaddress.ip_network(f"{lo}/{mask}", strict=False))
            except ValueError:
                pass
        elif r["prefix"]:
            nets.append(ipaddress.ip_network(f"{lo}/{r['prefix']}", strict=False))
        else:
            nets.append(ipaddress.ip_network(f"{lo}/64", strict=False))
        size = range_size(lo, hi)
        if lo.version == 4 and size > ctx.wide:
            F.append(mk("DNSM-005", it[3], it[2], f"dhcp-range={it[1]} ({size:,} addresses)"))
        if r["lease"] is not None and (r["lease"] < 0 or r["lease"] > ctx.long_lease):
            F.append(mk("DNSM-006", it[3], it[2], f"dhcp-range={it[1]} (lease {human_secs(r['lease'])})"))
        crit = [(ip, "router") for ip, _ in routers] + [(ip, "DNS") for ip in dns]
        hits = sorted({f"{ip} ({w})" for ip, w in crit if ip.version == lo.version and int(lo) <= int(ip) <= int(hi)})
        if hits:
            F.append(mk("DNSM-007", it[3], it[2], f"dhcp-range={it[1]} ⊇ {', '.join(hits)}"))
    for ip, it in routers:
        if nets and not any(ip.version == n.version and ip in n for n in nets):
            F.append(mk("DNSM-008", it[3], it[2], f"{it[0]}={it[1]} not in {', '.join(str(n) for n in nets)}"))
    # tftp
    if has("enable-tftp"):
        e = by["enable-tftp"][0]
        if not has("tftp-secure"):
            F.append(mk("DNSM-011", e[3], e[2], "enable-tftp without tftp-secure"))
        for _, v, line, f in by.get("tftp-root", []):
            target = v.split(",")[0]
            bad, why = unsafe_location(target, ctx.root)
            if bad:
                F.append(mk("DNSM-012", f, line, f"tftp-root={v} — {why}"))
    # scripts
    for k in ("dhcp-script", "dhcp-luascript"):
        for _, v, line, f in by.get(k, []):
            F.append(mk("DNSM-013", f, line, f"{k}={v}" + ("" if has("dhcp-scriptuser") else " (runs as root: no dhcp-scriptuser)")))
            bad, why = unsafe_location(v, ctx.root)
            if bad:
                F.append(mk("DNSM-014", f, line, f"{k}={v} — {why}"))
    for _, v, line, f in by.get("dhcp-leasefile", []):
        bad, why = unsafe_location(v, ctx.root)
        if bad:
            F.append(mk("DNSM-016", f, line, f"dhcp-leasefile={v} — {why}"))
    for _, v, line, f in by.get("dhcp-lease-max", []):
        try:
            if int(v) > 10000:
                F.append(mk("DNSM-018", f, line, f"dhcp-lease-max={v}"))
        except ValueError:
            pass
    if has("dhcp-sequential-ip"):
        s = by["dhcp-sequential-ip"][0]
        F.append(mk("DNSM-020", s[3], s[2], "dhcp-sequential-ip"))
    if not has("log-dhcp"):
        F.append(mk("DNSM-021", path, 0, "(log-dhcp not set)"))
    return res
