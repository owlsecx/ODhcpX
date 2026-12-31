from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .audit_context import Ctx, new_result
from .network_helpers import (
    b64_len, file_checks, human_secs, ip_or_none, is_external_ip, is_loopback_host,
    net_or_none, range_size, read_text, unsafe_location,
)
from .secret_masking import mk

# ═══════════════════════════════════════════════════════════════
# ISC KEA AUDITOR (JSON with comments)
# ═══════════════════════════════════════════════════════════════


def strip_json_comments(text: str) -> str:
    """Remove //, # and /* */ comments outside strings; drop <?include?> directives."""
    out: List[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1]); i += 2; continue
            if ch == '"':
                in_str = False
            i += 1; continue
        if ch == '"':
            in_str = True; out.append(ch); i += 1; continue
        if ch == "#" or text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("\n" * text.count("\n", i, j)); i = j; continue
        if text.startswith("<?", i):
            j = text.find("?>", i)
            j = n if j < 0 else j + 2
            i = j; continue
        out.append(ch); i += 1
    cleaned = "".join(out)
    return re.sub(r",(\s*[}\]])", r"\1", cleaned)


def json_line(text: str, needle: str, start: int = 0) -> int:
    """Best-effort line number of the first '"needle"' occurrence."""
    idx = text.find(f'"{needle}"', start)
    if idx < 0:
        idx = text.find(needle, start)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 0


def _kea_pool_bounds(pool: str) -> Optional[Tuple[Any, Any]]:
    pool = str(pool).strip()
    if "-" in pool:
        a, _, b = pool.partition("-")
        lo, hi = ip_or_none(a), ip_or_none(b)
        if lo is not None and hi is not None:
            return lo, hi
        return None
    net = net_or_none(pool)
    if net is not None:
        return net.network_address, net.broadcast_address
    return None


def _kea_options(lst: Any) -> List[Dict[str, Any]]:
    return [o for o in (lst or []) if isinstance(o, dict)]


def _kea_opt_ips(opts: List[Dict[str, Any]], names: Tuple[str, ...], codes: Tuple[int, ...]) -> List[Any]:
    out = []
    for o in opts:
        if str(o.get("name", "")).lower() in names or o.get("code") in codes:
            for v in str(o.get("data", "")).split(","):
                ip = ip_or_none(v)
                if ip is not None:
                    out.append(ip)
    return out


_KEA_RISK_HOOKS: Dict[str, str] = {
    "libdhcp_run_script": "KEA-003",
    "libdhcp_lease_cmds": "KEA-004",
    "libdhcp_host_cmds": "KEA-004",
    "libdhcp_subnet_cmds": "KEA-004",
    "libdhcp_class_cmds": "KEA-004",
    "libdhcp_cb_cmds": "KEA-004",
}


def _kea_sockets(d: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    cs = d.get("control-socket")
    if isinstance(cs, dict):
        out.append(cs)
    for s in d.get("control-sockets", []) or []:
        if isinstance(s, dict):
            out.append(s)
    cs2 = d.get("control-sockets")
    if isinstance(cs2, dict):
        for s in cs2.values():
            if isinstance(s, dict):
                out.append(s)
    return out


def _kea_http_checks(F: List[Dict[str, Any]], path: str, text: str, where: str,
                     host: str, port: Any, block: Dict[str, Any]) -> None:
    line = json_line(text, "http-host") or json_line(text, where)
    remote = not is_loopback_host(host or "127.0.0.1")
    if remote:
        F.append(mk("KEA-022", path, line, f"{where}: http-host {host}:{port}"))
    auth = block.get("authentication")
    clients = auth.get("clients") if isinstance(auth, dict) else None
    if not isinstance(auth, dict) or not clients:
        F.append(mk("KEA-023", path, json_line(text, "authentication") or line,
                    f"{where}: authentication " + ("missing" if not isinstance(auth, dict) else "clients empty"),
                    severity="critical" if remote else "high"))
    else:
        for c in clients:
            if isinstance(c, dict) and c.get("password"):
                F.append(mk("KEA-016", path, json_line(text, "password"),
                            f'{where}: client "{c.get("user", "?")}" "password": "{c.get("password")}"'))
    if remote and not (block.get("cert-file") and block.get("key-file")):
        F.append(mk("KEA-024", path, line, f"{where}: no cert-file/key-file"))


def _kea_db(F: List[Dict[str, Any]], path: str, text: str, label: str, db: Dict[str, Any],
            ctx: Ctx) -> None:
    t = str(db.get("type", "memfile")).lower()
    if t == "memfile":
        if db.get("persist") is False:
            F.append(mk("KEA-014", path, json_line(text, "persist"), f'{label}: "persist": false'))
        name = db.get("name")
        if name:
            bad, why = unsafe_location(str(name), ctx.root)
            if bad:
                F.append(mk("KEA-015", path, json_line(text, str(name)), f"{label}: {name} — {why}"))
    else:
        if db.get("password"):
            F.append(mk("KEA-016", path, json_line(text, "password"),
                        f'{label} ({t}): "user": "{db.get("user", "")}", "password": "{db.get("password")}"'))
        host = str(db.get("host", "localhost"))
        if not is_loopback_host(host) and not db.get("trust-anchor") and not db.get("cert-file"):
            F.append(mk("KEA-017", path, json_line(text, "host"), f"{label} ({t}) host {host} without TLS"))


def _kea_subnets(d: Dict[str, Any], v: str) -> List[Tuple[Dict[str, Any], List[Dict[str, Any]]]]:
    """Yield (subnet, inherited option-data list) including shared-networks."""
    key = "subnet4" if v == "4" else "subnet6"
    gopts = _kea_options(d.get("option-data"))
    out = [(s, gopts) for s in d.get(key, []) or [] if isinstance(s, dict)]
    for sn in d.get("shared-networks", []) or []:
        if isinstance(sn, dict):
            sopts = gopts + _kea_options(sn.get("option-data"))
            out += [(s, sopts) for s in sn.get(key, []) or [] if isinstance(s, dict)]
    return out


def _kea_dhcp(F: List[Dict[str, Any]], path: str, text: str, d: Dict[str, Any], v: str,
              ctx: Ctx, stats: Dict[str, Any]) -> None:
    label = f"Dhcp{v}"
    ifs = (d.get("interfaces-config") or {}).get("interfaces", []) or []
    if any(str(i).strip() == "*" for i in ifs):
        F.append(mk("KEA-001", path, json_line(text, "interfaces"), f'{label}.interfaces-config.interfaces = {json.dumps(ifs)}'))
    for s in _kea_sockets(d):
        st = str(s.get("socket-type", "unix")).lower()
        if st == "unix":
            name = str(s.get("socket-name", ""))
            bad, why = unsafe_location(name, ctx.root)
            if bad:
                F.append(mk("KEA-002", path, json_line(text, "socket-name"), f"{label}: {name} — {why}"))
        elif st in ("http", "https"):
            _kea_http_checks(F, path, text, f"{label} control-socket",
                             str(s.get("socket-address", "127.0.0.1")), s.get("socket-port", ""), s)
    hooks = [h for h in d.get("hooks-libraries", []) or [] if isinstance(h, dict)]
    has_script = False
    for h in hooks:
        lib = str(h.get("library", ""))
        base = os.path.basename(lib).split(".")[0]
        rid = _KEA_RISK_HOOKS.get(base)
        ln = json_line(text, lib)
        if rid:
            F.append(mk(rid, path, ln, f"{label} hook {lib}"))
        if base == "libdhcp_run_script":
            has_script = True
            sname = str((h.get("parameters") or {}).get("name", ""))
            bad, why = unsafe_location(sname, ctx.root)
            if sname and bad:
                F.append(mk("KEA-005", path, json_line(text, sname), f"run_script name {sname} — {why}",
                            detail="The run_script target can be replaced by local users."))
        bad, why = unsafe_location(lib, ctx.root)
        if bad:
            F.append(mk("KEA-005", path, ln, f"{lib} — {why}"))
    if "reservation-mode" in json.dumps(d):
        F.append(mk("KEA-006", path, json_line(text, "reservation-mode"), '"reservation-mode" present'))
    mt = d.get("multi-threading") or {}
    if isinstance(mt, dict) and mt.get("enable-multi-threading"):
        tps = int(mt.get("thread-pool-size", 0) or 0)
        pqs = int(mt.get("packet-queue-size", 0) or 0)
        why = []
        if has_script:
            why.append("run_script hook loaded")
        if tps > 64:
            why.append(f"thread-pool-size {tps}")
        if pqs > 1024:
            why.append(f"packet-queue-size {pqs}")
        if why:
            F.append(mk("KEA-013", path, json_line(text, "multi-threading"), f"{label}: " + ", ".join(why)))
    for lbl in ("lease-database", "hosts-database"):
        db = d.get(lbl)
        if isinstance(db, dict):
            _kea_db(F, path, text, f"{label}.{lbl}", db, ctx)
    for i, db in enumerate(d.get("hosts-databases", []) or []):
        if isinstance(db, dict):
            _kea_db(F, path, text, f"{label}.hosts-databases[{i}]", db, ctx)
    vl = d.get("valid-lifetime")
    if isinstance(vl, int) and vl > ctx.long_lease:
        F.append(mk("KEA-019", path, json_line(text, "valid-lifetime"), f"{label} valid-lifetime {vl} ({human_secs(vl)})"))
    if v == "4" and d.get("authoritative") is not True:
        F.append(mk("KEA-020", path, json_line(text, "Dhcp4"), f'Dhcp4 "authoritative": {json.dumps(d.get("authoritative", "unset"))}'))
    if d.get("ddns-send-updates", True) and isinstance(d.get("dhcp-ddns"), dict) and \
            d["dhcp-ddns"].get("enable-updates"):
        if not d.get("ddns-override-client-update") and \
                str(d.get("ddns-replace-client-name", "never")).lower() == "never":
            F.append(mk("KEA-021", path, json_line(text, "dhcp-ddns"), f"{label}: DDNS enabled, client names honoured"))
    gopts = _kea_options(d.get("option-data"))
    _kea_opts_check(F, path, text, label, gopts)
    subs = _kea_subnets(d, v)
    stats[f"{label}.subnets"] = len(subs)
    reserved: List[Any] = []
    for s, _ in subs:
        for r in s.get("reservations", []) or []:
            if isinstance(r, dict):
                for k in ("ip-address",):
                    ip = ip_or_none(r.get(k, ""))
                    if ip is not None:
                        reserved.append(ip)
                for a in r.get("ip-addresses", []) or []:
                    ip = ip_or_none(a)
                    if ip is not None:
                        reserved.append(ip)
    npools = 0
    for s, inh in subs:
        net = net_or_none(s.get("subnet", ""))
        sopts = _kea_options(s.get("option-data"))
        _kea_opts_check(F, path, text, f"{label} subnet {s.get('subnet')}", sopts)
        opts = inh + sopts
        routers = _kea_opt_ips(opts, ("routers",), (3,))
        dns = _kea_opt_ips(opts, ("domain-name-servers", "dns-servers"), (6, 23))
        if net is None:
            continue
        for r in routers:
            if r.version == net.version and r not in net:
                F.append(mk("KEA-010", path, json_line(text, str(r)), f"routers {r} not in {net}"))
        for p in s.get("pools", []) or []:
            if not isinstance(p, dict):
                continue
            npools += 1
            pool = str(p.get("pool", ""))
            b = _kea_pool_bounds(pool)
            ln = json_line(text, pool.split("-")[0].strip())
            if b is None:
                continue
            lo, hi = b
            if lo.version != net.version or lo not in net or hi not in net:
                F.append(mk("KEA-009", path, ln, f"pool {pool} vs subnet {net}"))
                continue
            size = range_size(lo, hi)
            if net.version == 4 and net.num_addresses > 8 and size >= 0.9 * (net.num_addresses - 2) \
                    and not (p.get("client-class") or p.get("client-classes") or p.get("require-client-classes")):
                F.append(mk("KEA-007", path, ln, f"pool {pool} = {size:,}/{net.num_addresses - 2:,} hosts of {net}"))
            crit = [(ip, "router") for ip in routers] + [(ip, "DNS") for ip in dns] + \
                   [(ip, "reservation") for ip in reserved]
            hits = sorted({f"{ip} ({w})" for ip, w in crit
                           if ip.version == lo.version and int(lo) <= int(ip) <= int(hi)})
            if hits:
                F.append(mk("KEA-008", path, ln, f"pool {pool} ⊇ {', '.join(hits)}"))
    stats[f"{label}.pools"] = npools
    for lg in d.get("loggers", []) or []:
        if isinstance(lg, dict) and str(lg.get("severity", "")).upper() == "DEBUG":
            F.append(mk("KEA-018", path, json_line(text, "DEBUG"), f"logger {lg.get('name')} severity DEBUG"))


def _kea_opts_check(F: List[Dict[str, Any]], path: str, text: str, where: str,
                    opts: List[Dict[str, Any]]) -> None:
    for o in opts:
        name = str(o.get("name", "")).lower()
        code = o.get("code")
        if code == 252 or "wpad" in name:
            F.append(mk("KEA-012", path, json_line(text, "wpad") or json_line(text, "252"), f"{where}: option {name or code}"))
        if name in ("domain-name-servers", "dns-servers") or code in (6, 23):
            ext = [x for x in (ip_or_none(v) for v in str(o.get("data", "")).split(",")) if is_external_ip(x)]
            if ext:
                F.append(mk("KEA-011", path, json_line(text, str(ext[0])), f"{where}: {name or code} = {o.get('data')}"))


def _kea_agent(F: List[Dict[str, Any]], path: str, text: str, d: Dict[str, Any], ctx: Ctx) -> None:
    _kea_http_checks(F, path, text, "Control-agent", str(d.get("http-host", "127.0.0.1")),
                     d.get("http-port", 8000), d)
    cs = d.get("control-sockets") or {}
    if isinstance(cs, dict):
        for svc, s in cs.items():
            if isinstance(s, dict):
                name = str(s.get("socket-name", ""))
                bad, why = unsafe_location(name, ctx.root)
                if bad:
                    F.append(mk("KEA-002", path, json_line(text, name), f"Control-agent {svc}: {name} — {why}"))
    for h in d.get("hooks-libraries", []) or []:
        if isinstance(h, dict):
            lib = str(h.get("library", ""))
            bad, why = unsafe_location(lib, ctx.root)
            if bad:
                F.append(mk("KEA-005", path, json_line(text, lib), f"{lib} — {why}"))


def _kea_d2(F: List[Dict[str, Any]], path: str, text: str, d: Dict[str, Any], ctx: Ctx) -> None:
    ip = str(d.get("ip-address", "127.0.0.1"))
    if not is_loopback_host(ip):
        F.append(mk("KEA-025", path, json_line(text, "ip-address"), f"DhcpDdns ip-address {ip}"))
    for k in d.get("tsig-keys", []) or []:
        if not isinstance(k, dict):
            continue
        alg = str(k.get("algorithm", "")).upper()
        if "MD5" in alg:
            F.append(mk("KEA-026", path, json_line(text, str(k.get("name", ""))), f"tsig-key {k.get('name')} {alg}"))
        if k.get("secret"):
            sec_len = b64_len(str(k.get("secret")))
            F.append(mk("KEA-016", path, json_line(text, "secret"),
                        f'tsig-key {k.get("name")} "secret": "{k.get("secret")}"'))
            if sec_len < 16:
                F.append(mk("DHCPD-018", path, json_line(text, "secret"), f"tsig-key {k.get('name')}: {sec_len} bytes"))
    for direction in ("forward-ddns", "reverse-ddns"):
        for dom in ((d.get(direction) or {}).get("ddns-domains", []) or []):
            if isinstance(dom, dict) and not dom.get("key-name"):
                F.append(mk("KEA-027", path, json_line(text, str(dom.get("name", ""))),
                            f"{direction} domain {dom.get('name')} without key-name"))
    for s in _kea_sockets(d):
        name = str(s.get("socket-name", ""))
        bad, why = unsafe_location(name, ctx.root)
        if name and bad:
            F.append(mk("KEA-002", path, json_line(text, name), f"DhcpDdns: {name} — {why}"))


def audit_kea(path: str, ctx: Ctx) -> Dict[str, Any]:
    res = new_result("kea", path)
    p = Path(path)
    text, why = read_text(p)
    if text is None:
        res["errors"].append(why)
        res["findings"].append(mk("GEN-003", path, 0, why))
        return res
    has_secret = bool(re.search(r'(?i)"(password|secret)"\s*:\s*"[^"]+', strip_json_comments(text)))
    res["findings"].extend(file_checks(p, text, has_secret))
    try:
        data = json.loads(strip_json_comments(text))
    except ValueError as e:
        res["errors"].append(f"JSON: {e}")
        res["findings"].append(mk("KEA-028", path, getattr(e, "lineno", 0), str(e)))
        return res
    if not isinstance(data, dict):
        res["findings"].append(mk("KEA-028", path, 0, "top level is not an object"))
        return res
    F = res["findings"]
    sections = []
    for key in ("Dhcp4", "Dhcp6"):
        if isinstance(data.get(key), dict):
            sections.append(key)
            _kea_dhcp(F, path, text, data[key], key[-1], ctx, res["stats"])
    if isinstance(data.get("Control-agent"), dict):
        sections.append("Control-agent")
        _kea_agent(F, path, text, data["Control-agent"], ctx)
    if isinstance(data.get("DhcpDdns"), dict):
        sections.append("DhcpDdns")
        _kea_d2(F, path, text, data["DhcpDdns"], ctx)
    if not sections:
        res["findings"].append(mk("KEA-028", path, 0, "no Dhcp4/Dhcp6/Control-agent/DhcpDdns section"))
    res["stats"]["sections"] = ",".join(sections)
    # de-duplicate identical (rule, line, evidence)
    seen = set(); uniq = []
    for f in F:
        k = (f["rule"], f["line"], f["evidence"])
        if k not in seen:
            seen.add(k); uniq.append(f)
    res["findings"] = uniq
    return res
