from __future__ import annotations

from .presence import path_entries, path_is_dir, path_is_file
import os
import re
from pathlib import Path
from typing import List, Optional, Tuple

from .auditor_dhcpd import audit_dhcpd
from .auditor_dnsmasq import audit_dnsmasq
from .auditor_kea import audit_kea
from .auditor_radvd import audit_radvd
from .network_helpers import read_text

# ═══════════════════════════════════════════════════════════════
# DISCOVERY + AUDIT ENGINE
# ═══════════════════════════════════════════════════════════════

AUDITORS = {
    "dhcpd": audit_dhcpd, "kea": audit_kea, "dnsmasq": audit_dnsmasq, "radvd": audit_radvd,
}

_KNOWN_LOCATIONS: List[Tuple[str, str]] = [
    ("dhcpd", "etc/dhcp/dhcpd.conf"), ("dhcpd", "etc/dhcp/dhcpd6.conf"),
    ("dhcpd", "etc/dhcpd.conf"), ("dhcpd", "etc/dhcpd6.conf"),
    ("dhcpd", "usr/local/etc/dhcpd.conf"), ("dhcpd", "etc/dhcp3/dhcpd.conf"),
    ("kea", "etc/kea/kea-dhcp4.conf"), ("kea", "etc/kea/kea-dhcp6.conf"),
    ("kea", "etc/kea/kea-ctrl-agent.conf"), ("kea", "etc/kea/kea-dhcp-ddns.conf"),
    ("kea", "usr/local/etc/kea/kea-dhcp4.conf"), ("kea", "usr/local/etc/kea/kea-dhcp6.conf"),
    ("kea", "usr/local/etc/kea/kea-ctrl-agent.conf"),
    ("dnsmasq", "etc/dnsmasq.conf"), ("dnsmasq", "usr/local/etc/dnsmasq.conf"),
    ("radvd", "etc/radvd.conf"), ("radvd", "usr/local/etc/radvd.conf"),
]

_SKIP_DIRS = {"proc", "sys", "dev", "run", "tmp", "var", "home", "root", "usr", "srv",
              "snap", "boot", "lost+found", "mnt", "media", "lib", "lib64", "bin", "sbin"}


def classify(path: Path) -> Optional[str]:
    """Guess the daemon type from a file name / location / contents."""
    nm = path.name.lower()
    parent = path.parent.name.lower()
    if nm in ("dhcpd.conf", "dhcpd6.conf") or (nm.endswith(".conf") and parent in ("dhcp", "dhcp3")
                                                and nm.startswith("dhcpd")):
        return "dhcpd"
    if nm.startswith("kea-") and (nm.endswith(".conf") or nm.endswith(".json")):
        return "kea"
    if nm == "dnsmasq.conf":
        return "dnsmasq"
    if nm == "radvd.conf":
        return "radvd"
    return None


def sniff(path: Path) -> Optional[str]:
    """Content sniffing for arbitrary file names."""
    text, _ = read_text(path)
    if not text:
        return None
    head = text[:20000]
    if re.search(r'"(Dhcp4|Dhcp6|Control-agent|DhcpDdns)"\s*:', head):
        return "kea"
    if re.search(r"(?m)^\s*interface\s+\S+\s*\{[^}]*Adv\w+", head):
        return "radvd"
    if re.search(r"(?m)^\s*(subnet6?\s+\S+.*\{|ddns-update-style|authoritative\s*;|option\s+domain-name)", head):
        return "dhcpd"
    if re.search(r"(?m)^\s*(dhcp-range|dhcp-option|dhcp-host|interface)=", head):
        return "dnsmasq"
    return None


def discover(root: str, max_depth: int = 5) -> List[Tuple[str, str]]:
    """Find DHCP/RA server configs below root (offline image or live '/')."""
    found: List[Tuple[str, str]] = []
    seen = set()
    rp = Path(root)
    for srv, rel in _KNOWN_LOCATIONS:
        p = rp / rel
        if path_is_file(p):
            rpath = str(p.resolve())
            if rpath not in seen:
                seen.add(rpath); found.append((srv, str(p)))
    starts = [rp / "etc", rp / "usr" / "local" / "etc", rp / "opt"]
    if str(rp.resolve()) != "/":
        starts.append(rp)
    for st in starts:
        if not path_is_dir(st):
            continue
        base_depth = len(st.parts)
        for dirpath, dirnames, filenames in os.walk(st, followlinks=False):
            depth = len(Path(dirpath).parts) - base_depth
            if st == rp:
                dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and d != "etc"]
            if depth >= max_depth:
                dirnames[:] = []
            for fn in filenames:
                p = Path(dirpath) / fn
                srv = classify(p)
                if srv is None:
                    continue
                rpath = str(p.resolve())
                if rpath in seen:
                    continue
                seen.add(rpath); found.append((srv, str(p)))
    # stand-alone dnsmasq.d snippets only if no main dnsmasq.conf includes them
    if not any(s == "dnsmasq" for s, _ in found):
        dd = rp / "etc" / "dnsmasq.d"
        if path_is_dir(dd):
            for p in sorted(path_entries(dd)):
                if path_is_file(p) and sniff(p) == "dnsmasq":
                    found.append(("dnsmasq", str(p)))
    return found
