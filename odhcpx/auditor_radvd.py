from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

from .audit_context import new_result
from .brace_parser import Node, parse_braced
from .network_helpers import (
    file_checks, human_secs, ip_or_none, is_external_ip, net_or_none, parse_duration, read_text,
)
from .secret_masking import mk

# ═══════════════════════════════════════════════════════════════
# RADVD AUDITOR
# ═══════════════════════════════════════════════════════════════


def _rv(node: Node, kw: str) -> Optional[Node]:
    for k in node.kids or []:
        if k.kids is None and k.t and k.t[0].lower() == kw.lower():
            return k
    return None


def _rv_val(node: Node, kw: str) -> str:
    n = _rv(node, kw)
    return n.arg(1).lower() if n is not None else ""


def _rv_secs(node: Node, kw: str) -> Optional[int]:
    v = _rv_val(node, kw)
    if not v:
        return None
    return parse_duration(v)


def audit_radvd(path: str, ctx) -> Dict[str, Any]:
    res = new_result("radvd", path)
    p = Path(path)
    text, why = read_text(p)
    if text is None:
        res["errors"].append(why)
        res["findings"].append(mk("GEN-003", path, 0, why))
        return res
    res["findings"].extend(file_checks(p, text, False))
    nodes, warns = parse_braced(text, path)
    res["errors"].extend(warns)
    F = res["findings"]
    ifaces = [n for n in nodes if n.kw == "interface" and n.kids is not None]
    nprefix = 0
    for itf in ifaces:
        name = itf.arg(1)
        send = _rv_val(itf, "AdvSendAdvert")
        if send == "on":
            n = _rv(itf, "AdvSendAdvert")
            F.append(mk("RADVD-001", path, n.line if n else itf.line, f"interface {name}: AdvSendAdvert on"))
        dl = _rv_secs(itf, "AdvDefaultLifetime")
        dln = _rv(itf, "AdvDefaultLifetime")
        if dl is not None and dln is not None:
            if dl < 0 or dl > 9000:
                F.append(mk("RADVD-002", path, dln.line, f"interface {name}: {dln.text()}"))
            elif dl > 1800:
                F.append(mk("RADVD-003", path, dln.line, f"interface {name}: {dln.text()}"))
        managed = _rv_val(itf, "AdvManagedFlag") == "on"
        other = _rv_val(itf, "AdvOtherConfigFlag") == "on"
        rdnss = [k for k in itf.kids or [] if k.kw == "rdnss" and k.kids is not None]
        if managed:
            n = _rv(itf, "AdvManagedFlag")
            F.append(mk("RADVD-005", path, n.line if n else itf.line, f"interface {name}: AdvManagedFlag on"))
        prefixes = [k for k in itf.kids or [] if k.kw == "prefix" and k.kids is not None]
        if send == "on" and not managed and not other and not rdnss and prefixes:
            F.append(mk("RADVD-004", path, itf.line, f"interface {name}: SLAAC-only, no RDNSS"))
        for nm, rid_bad in (("MinRtrAdvInterval", 3), ("MaxRtrAdvInterval", 4)):
            n = _rv(itf, nm)
            if n is not None:
                try:
                    val = float(n.arg(1))
                except ValueError:
                    continue
                if val < rid_bad or val > 1800:
                    F.append(mk("RADVD-013", path, n.line, f"interface {name}: {n.text()}"))
        pref = _rv(itf, "AdvDefaultPreference")
        if pref is not None and pref.arg(1).lower() == "high":
            F.append(mk("RADVD-015", path, pref.line, f"interface {name}: {pref.text()}"))
        mtu = _rv(itf, "AdvLinkMTU")
        if mtu is not None:
            try:
                mv = int(mtu.arg(1))
                if 0 < mv < 1280:
                    F.append(mk("RADVD-016", path, mtu.line, f"interface {name}: {mtu.text()}"))
            except ValueError:
                pass
        for pf in prefixes:
            nprefix += 1
            pnet = net_or_none(pf.arg(1))
            label = f"interface {name} prefix {pf.arg(1)}"
            vl = _rv_secs(pf, "AdvValidLifetime")
            pl = _rv_secs(pf, "AdvPreferredLifetime")
            vn = _rv(pf, "AdvValidLifetime")
            pn = _rv(pf, "AdvPreferredLifetime")
            if vl is not None and vn is not None:
                if vl < 0:
                    F.append(mk("RADVD-006", path, vn.line, f"{label}: {vn.text()}"))
                elif vl > ctx.long_lease:
                    F.append(mk("RADVD-007", path, vn.line, f"{label}: {vn.text()} ({human_secs(vl)})"))
            if pl is not None and pn is not None and (pl < 0 or pl > ctx.long_lease):
                F.append(mk("RADVD-008", path, pn.line, f"{label}: {pn.text()}",
                            severity="high" if pl < 0 else None))
            auto = _rv_val(pf, "AdvAutonomous") != "off"
            if auto and pnet is not None and pnet.prefixlen != 64 and not pf.arg(1).startswith("::/"):
                F.append(mk("RADVD-009", path, pf.line, f"{label}: AdvAutonomous on /{pnet.prefixlen}"))
            if _rv_val(pf, "DeprecatePrefix") != "on":
                F.append(mk("RADVD-014", path, pf.line, f"{label}: DeprecatePrefix off"))
        for rd in rdnss:
            ips = [ip_or_none(t) for t in rd.t[1:]]
            ext = [str(x) for x in ips if is_external_ip(x)]
            if ext:
                F.append(mk("RADVD-010", path, rd.line, f"interface {name}: RDNSS {' '.join(ext)}"))
            lt = _rv_secs(rd, "AdvRDNSSLifetime")
            if lt is not None and lt < 0:
                ln = _rv(rd, "AdvRDNSSLifetime")
                F.append(mk("RADVD-011", path, ln.line if ln else rd.line, f"interface {name}: AdvRDNSSLifetime infinity"))
        for rt in [k for k in itf.kids or [] if k.kw == "route" and k.kids is not None]:
            lt = _rv_secs(rt, "AdvRouteLifetime")
            if lt is not None and lt < 0:
                ln = _rv(rt, "AdvRouteLifetime")
                F.append(mk("RADVD-012", path, ln.line if ln else rt.line, f"route {rt.arg(1)}: AdvRouteLifetime infinity"))
        for ds in [k for k in itf.kids or [] if k.kw == "dnssl" and k.kids is not None]:
            lt = _rv_secs(ds, "AdvDNSSLLifetime")
            if lt is not None and lt < 0:
                ln = _rv(ds, "AdvDNSSLLifetime")
                F.append(mk("RADVD-017", path, ln.line if ln else ds.line, "AdvDNSSLLifetime infinity"))
    res["stats"] = {"interfaces": len(ifaces), "prefixes": nprefix}
    return res
