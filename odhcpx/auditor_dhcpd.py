from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .audit_context import Ctx, new_result
from .brace_parser import Node, _graft, parse_braced, unq, walk
from .network_helpers import (
    b64_len, file_checks, human_secs, ip_or_none, is_external_ip, net_or_none,
    parse_duration, range_size, read_text, resolve, unsafe_location,
)
from .secret_masking import mk

# ═══════════════════════════════════════════════════════════════
# ISC DHCPD AUDITOR
# ═══════════════════════════════════════════════════════════════

_CLIENT_DATA_RE = re.compile(
    r"(?i)option\s+(host-name|client-identifier|vendor-class-identifier|user-class|fqdn\.|"
    r"agent\.|dhcp-client-identifier|domain-name)|hardware|substring|binary-to-ascii|"
    r"suffix\s*\(|pick-first-value|packet\s*\(|leased-address|config-option")


def _dhcpd_load(path: Path, ctx: Ctx, depth: int, res: Dict[str, Any],
                parent: Optional[Node] = None) -> List[Node]:
    text, why = read_text(path)
    if text is None:
        if depth == 0:
            res["errors"].append(why)
            res["findings"].append(mk("GEN-003", str(path), 0, why))
        else:
            res["findings"].append(mk("DHCPD-031", str(path), 0, why))
        return []
    has_secret = bool(re.search(r"(?im)^\s*secret\s", text))
    res["findings"].extend(file_checks(path, text, has_secret))
    nodes, warns = parse_braced(text, str(path))
    for w in warns:
        res["errors"].append(f"{path}: {w}")
    _graft(nodes, parent)
    if depth >= ctx.max_depth:
        return nodes
    expanded: List[Node] = []
    for n in nodes:
        expanded.append(n)
        if n.kw == "include" and len(n.t) > 1:
            inc = resolve(n.arg(1), ctx.root, str(path.parent))
            res["includes"].append(str(inc))
            expanded.extend(_dhcpd_load(inc, ctx, depth + 1, res, parent))
    for n in nodes:
        if n.kids:
            n.kids = _expand_kids(n, path, ctx, depth, res)
    return expanded


def _expand_kids(node: Node, path: Path, ctx: Ctx, depth: int, res: Dict[str, Any]) -> List[Node]:
    out: List[Node] = []
    for k in node.kids or []:
        out.append(k)
        if k.kw == "include" and len(k.t) > 1:
            inc = resolve(k.arg(1), ctx.root, str(path.parent))
            res["includes"].append(str(inc))
            out.extend(_dhcpd_load(inc, ctx, depth + 1, res, node))
        elif k.kids:
            k.kids = _expand_kids(k, path, ctx, depth, res)
    return out


def _option_values(n: Node) -> List[str]:
    """For 'option NAME v1, v2;' return [v1, v2]."""
    vals = [unq(t) for t in n.t[2:] if t != ","]
    return vals


def _scope_of(n: Node) -> Optional[Node]:
    """Nearest enclosing subnet / shared-network / pool / host / group / class."""
    for a in n.ancestors():
        if a.kw in ("subnet", "subnet6", "shared-network", "pool", "pool6", "host", "group", "class"):
            return a
    return None


def _enclosing(n: Node, kw: str) -> Optional[Node]:
    for a in n.ancestors():
        if a.kw == kw:
            return a
    return None


def _subnet_net(n: Node) -> Optional[Any]:
    if n.kw == "subnet" and len(n.t) >= 4 and n.t[2].lower() == "netmask":
        try:
            return ipaddress.ip_network(f"{n.t[1]}/{n.t[3]}", strict=False)
        except ValueError:
            return None
    if n.kw == "subnet6" and len(n.t) >= 2:
        return net_or_none(n.t[1])
    return None


def _inherited_option(n: Node, name: str, all_nodes: List[Node]) -> List[Tuple[Node, List[str]]]:
    """Find 'option NAME' statements directly inside scope n (or global if n is None)."""
    pool = n.kids if n is not None else all_nodes
    return [(k, _option_values(k)) for k in (pool or [])
            if k.kw == "option" and len(k.t) > 1 and k.t[1].lower() == name]


def audit_dhcpd(path: str, ctx: Ctx) -> Dict[str, Any]:
    res = new_result("dhcpd", path)
    p = Path(path)
    top = _dhcpd_load(p, ctx, 0, res)
    if not top and res["errors"]:
        return res
    F = res["findings"]
    allnodes = list(walk(top))
    stmts = [n for n in allnodes if n.kids is None]
    blocks = [n for n in allnodes if n.kids is not None]
    globals_ = [n for n in top if n.kids is None]

    def fname(n: Node) -> str:
        return n.file or path

    # ── authoritative ──
    auth = [n for n in stmts if n.kw == "authoritative"]
    not_auth = [n for n in stmts if n.kw == "not" and len(n.t) > 1 and n.t[1].lower() == "authoritative"]
    # DHCPNAK and DHCPREQUEST are DHCPv4 only; a dhcpd6.conf has nothing to set there
    v6_only = any(b.kw == "subnet6" for b in blocks) and not any(b.kw == "subnet" for b in blocks)
    if not auth and not v6_only:
        ev = not_auth[0].text() if not_auth else "(no 'authoritative;' statement)"
        F.append(mk("DHCPD-001", fname(not_auth[0]) if not_auth else path,
                    not_auth[0].line if not_auth else 0, ev))

    # ── keys ──
    keys: Dict[str, Dict[str, Any]] = {}
    for b in blocks:
        if b.kw == "key" and len(b.t) > 1:
            name = b.arg(1)
            alg_n = b.first("algorithm")
            sec_n = b.first("secret")
            keys[name] = {"node": b, "alg": (alg_n.arg(1).lower() if alg_n else "hmac-md5"),
                          "secret": (sec_n.arg(1) if sec_n else ""), "used_omapi": False}
            if sec_n is not None and fname(sec_n) == path:
                F.append(mk("DHCPD-006", fname(sec_n), sec_n.line, sec_n.text()))
    # ── OMAPI ──
    omapi_port = [n for n in stmts if n.kw == "omapi-port"]
    omapi_key = [n for n in stmts if n.kw == "omapi-key"]
    if omapi_port:
        if not omapi_key:
            F.append(mk("DHCPD-016", fname(omapi_port[0]), omapi_port[0].line, omapi_port[0].text()))
        else:
            kname = omapi_key[0].arg(1)
            k = keys.get(kname)
            if k is not None:
                k["used_omapi"] = True
                if "md5" in k["alg"]:
                    F.append(mk("DHCPD-017", fname(k["node"]), k["node"].line,
                                f"key {kname} algorithm {k['alg']}"))
            elif not any(f["rule"] == "DHCPD-031" for f in F):   # it may be in an unread include
                F.append(mk("DHCPD-016", fname(omapi_key[0]), omapi_key[0].line,
                            f"omapi-key {kname} references undefined key",
                            detail="OMAPI references a key that is not defined; dhcpd will "
                                   "fail or run OMAPI unprotected depending on version."))
    for kname, k in keys.items():
        if "md5" in k["alg"] and not k["used_omapi"]:
            F.append(mk("DHCPD-005", fname(k["node"]), k["node"].line,
                        f"key {kname} algorithm {k['alg']}"))
        if k["secret"] and b64_len(k["secret"]) < 16:
            F.append(mk("DHCPD-018", fname(k["node"]), k["node"].line,
                        f"key {kname}: {b64_len(k['secret'])} bytes of key material"))

    # ── DDNS ──
    style_n = [n for n in stmts if n.kw == "ddns-update-style"]
    style = style_n[-1].arg(1).lower() if style_n else "none"
    upd_n = [n for n in stmts if n.kw == "ddns-updates"]
    upd_off = bool(upd_n and upd_n[-1].arg(1).lower() in ("off", "false"))
    ddns_active = style in ("interim", "standard", "ad-hoc") and not upd_off
    zones = [b for b in blocks if b.kw == "zone"]
    if ddns_active:
        unsigned = [z for z in zones if z.first("key") is None]
        if not zones:
            F.append(mk("DHCPD-002", fname(style_n[-1]), style_n[-1].line,
                        f"ddns-update-style {style}; no zone/key declared"))
        for z in unsigned:
            F.append(mk("DHCPD-002", fname(z), z.line, f"zone {z.arg(1)} without key"))
        cu_allow = [n for n in stmts if n.kw == "allow" and n.arg(1).lower() == "client-updates"]
        cu_ignore = [n for n in stmts if n.kw in ("ignore", "deny") and n.arg(1).lower() == "client-updates"]
        if cu_allow or not cu_ignore:
            ev = cu_allow[0].text() if cu_allow else "(client-updates not ignored)"
            F.append(mk("DHCPD-003", fname(cu_allow[0]) if cu_allow else path,
                        cu_allow[0].line if cu_allow else 0, ev))

    # ── allow/deny/misc statements ──
    for n in stmts:
        kw, a1 = n.kw, n.arg(1).lower()
        if kw == "allow" and a1 == "unknown-clients":
            F.append(mk("DHCPD-004", fname(n), n.line, n.text()))
        elif kw == "allow" and a1 in ("bootp", "dynamic-bootp"):
            F.append(mk("DHCPD-024", fname(n), n.line, n.text()))
        elif kw == "range" and a1 == "dynamic-bootp":
            F.append(mk("DHCPD-024", fname(n), n.line, n.text()))
        elif kw == "ignore-client-uids" and a1 in ("true", "on"):
            F.append(mk("DHCPD-022", fname(n), n.line, n.text()))
        elif kw == "ping-check" and a1 in ("false", "off"):
            F.append(mk("DHCPD-028", fname(n), n.line, n.text()))
        elif kw == "max-lease-time" or kw == "default-lease-time":
            v = parse_duration(a1)
            if v is not None and (v < 0 or v > ctx.long_lease):
                F.append(mk("DHCPD-026", fname(n), n.line, f"{n.text()} ({human_secs(v)})"))
        elif kw == "lease-file-name":
            bad, why = unsafe_location(n.arg(1), ctx.root)
            if bad:
                F.append(mk("DHCPD-021", fname(n), n.line, f"{n.text()} — {why}"))
        elif kw in ("next-server", "filename"):
            if not any(f["rule"] == "DHCPD-030" for f in F):
                F.append(mk("DHCPD-030", fname(n), n.line, n.text()))
        elif kw == "option" and len(n.t) > 1:
            oname = n.t[1].lower()
            if "wpad" in oname:
                F.append(mk("DHCPD-029", fname(n), n.line, n.text()))
            elif " code 252 " in f" {n.text().lower()} ":
                F.append(mk("DHCPD-029", fname(n), n.line, n.text()))
            elif oname in ("domain-name-servers", "dhcp6.name-servers"):
                for v in _option_values(n):
                    if is_external_ip(ip_or_none(v)):
                        F.append(mk("DHCPD-007", fname(n), n.line, n.text()))
                        break
    olpc = [n for n in stmts if n.kw == "one-lease-per-client"]
    if not v6_only and (not olpc or olpc[-1].arg(1).lower() in ("false", "off")):
        F.append(mk("DHCPD-023", fname(olpc[-1]) if olpc else path, olpc[-1].line if olpc else 0,
                    olpc[-1].text() if olpc else "(not set — default false)"))

    # ── execute() ──
    for n in stmts:
        txt = n.text()
        if re.search(r"(?i)\bexecute\s*\(", txt) or any(t.lower().startswith("execute") for t in n.t):
            anc = n.ancestors()
            in_class = any(a.kw in ("class", "subclass") for a in anc)
            client_data = bool(_CLIENT_DATA_RE.search(txt))
            if client_data or in_class:
                F.append(mk("DHCPD-020", fname(n), n.line, txt,
                            detail="execute() inside a class/on-event with client-derived "
                                   "arguments" if client_data else
                                   "execute() inside a class whose membership is client-controlled "
                                   "(match on client options)."))
            else:
                F.append(mk("DHCPD-019", fname(n), n.line, txt))
            m = re.search(r'execute\s*\(\s*"([^"]+)"', txt)
            if m:
                bad, why = unsafe_location(m.group(1), ctx.root)
                if bad:
                    F.append(mk("DHCPD-020", fname(n), n.line, f"{m.group(1)} — {why}",
                                detail="The executed program lives in an unsafe location: "
                                       "anyone who can write it gets code execution as dhcpd."))

    # ── failover ──
    for b in blocks:
        if b.kw == "failover" and b.arg(1).lower() == "peer":
            kws = {k.kw for k in (b.kids or [])}
            role = "primary" if "primary" in kws else ("secondary" if "secondary" in kws else "")
            if role == "primary":
                if "mclt" not in kws:
                    F.append(mk("DHCPD-013", fname(b), b.line, b.text()))
                if "split" not in kws and "hba" not in kws:
                    F.append(mk("DHCPD-014", fname(b), b.line, b.text()))
            F.append(mk("DHCPD-015", fname(b), b.line, f"{b.text()} ({role or 'role?'})"))

    # ── subnets / ranges / routers / reservations ──
    fixed: List[Tuple[Any, Node]] = []
    for n in stmts:
        if n.kw in ("fixed-address", "fixed-address6"):
            for v in [t for t in n.t[1:] if t != ","]:
                ip = ip_or_none(unq(v))
                if ip is not None:
                    fixed.append((ip, n))
    global_dns = [ip_or_none(v) for k, vals in _inherited_option(None, "domain-name-servers", globals_)  # type: ignore[arg-type]
                  for v in vals]
    global_dns = [x for x in global_dns if x is not None]
    scopes: List[Dict[str, Any]] = []
    for b in blocks:
        if b.kw not in ("subnet", "subnet6"):
            continue
        net = _subnet_net(b)
        if net is None:
            res["errors"].append(f"line {b.line}: unparseable subnet '{b.text()}'")
            continue
        sub_stmts = [n for n in walk(b.kids or []) if n.kids is None]
        routers: List[Tuple[Any, Node]] = []
        dns: List[Any] = list(global_dns)
        ranges: List[Tuple[Any, Any, Node]] = []
        for n in sub_stmts:
            if n.kw == "option" and len(n.t) > 1 and n.t[1].lower() == "routers":
                for v in _option_values(n):
                    ip = ip_or_none(v)
                    if ip is not None:
                        routers.append((ip, n))
            elif n.kw == "option" and len(n.t) > 1 and n.t[1].lower() == "domain-name-servers":
                dns.extend([x for x in (ip_or_none(v) for v in _option_values(n)) if x is not None])
            elif n.kw in ("range", "range6"):
                vals = [unq(t) for t in n.t[1:] if t.lower() != "dynamic-bootp" and t != ","]
                if n.kw == "range6" and len(vals) == 1 and "/" in vals[0]:
                    sub = net_or_none(vals[0])
                    if sub is not None:
                        ranges.append((sub.network_address, sub.broadcast_address, n))
                    continue
                if not vals:
                    continue
                lo = ip_or_none(vals[0]); hi = ip_or_none(vals[1]) if len(vals) > 1 else lo
                if lo is not None and hi is not None and lo.version == hi.version:
                    ranges.append((lo, hi, n))
        if net.version == 4 and net.prefixlen < 16:
            F.append(mk("DHCPD-009", fname(b), b.line, f"{b.text()} (/{net.prefixlen})"))
        for ip, rn in routers:
            if ip.version == net.version and ip not in net:
                F.append(mk("DHCPD-025", fname(rn), rn.line, f"{rn.text()} not in {net}"))
        for lo, hi, rn in ranges:
            if lo.version != net.version or lo not in net or hi not in net:
                F.append(mk("DHCPD-010", fname(rn), rn.line, f"{rn.text()} vs subnet {net}"))
                continue
            size = range_size(lo, hi)
            if net.version == 4 and size > ctx.wide:
                F.append(mk("DHCPD-009", fname(rn), rn.line, f"{rn.text()} ({size:,} addresses)"))
            crit = [(ip, "router") for ip, _ in routers] + [(ip, "DNS") for ip in dns] + \
                   [(ip, "fixed-address") for ip, _ in fixed]
            hits = sorted({f"{ip} ({what})" for ip, what in crit
                           if ip.version == lo.version and int(lo) <= int(ip) <= int(hi)})
            if hits:
                F.append(mk("DHCPD-008", fname(rn), rn.line, f"{rn.text()} ⊇ {', '.join(hits)}"))
        scopes.append({"node": b, "net": net, "ranges": ranges, "routers": routers,
                       "shared": _enclosing(b, "shared-network")})
    # cross-subnet overlap
    all_ranges = [(lo, hi, rn, s["net"]) for s in scopes for lo, hi, rn in s["ranges"]]
    seen_pairs = set()
    for i in range(len(all_ranges)):
        for j in range(i + 1, len(all_ranges)):
            a, b2 = all_ranges[i], all_ranges[j]
            if a[3] == b2[3] or a[0].version != b2[0].version:
                continue
            if int(a[0]) <= int(b2[1]) and int(b2[0]) <= int(a[1]):
                key = (a[2].line, b2[2].line)
                if key not in seen_pairs:
                    seen_pairs.add(key)
                    F.append(mk("DHCPD-011", fname(b2[2]), b2[2].line,
                                f"{a[2].text()} (line {a[2].line}) ∩ {b2[2].text()}"))
    # shared-network checks
    for b in blocks:
        if b.kw != "shared-network":
            continue
        subs = [s for s in scopes if s["shared"] is b]
        if len(subs) == 1:
            F.append(mk("DHCPD-012", fname(b), b.line, f"shared-network {b.arg(1)} → {subs[0]['net']}"))
        gws = {str(ip) for s in subs for ip, _ in s["routers"]}
        if len(subs) > 1 and len(gws) > 1:
            F.append(mk("DHCPD-027", fname(b), b.line,
                        f"shared-network {b.arg(1)} routers: {', '.join(sorted(gws))}"))
    res["stats"] = {"statements": len(stmts), "blocks": len(blocks), "subnets": len(scopes),
                    "ranges": len(all_ranges), "keys": len(keys), "zones": len(zones),
                    "includes": len(res["includes"]), "ddns": style}
    return res
