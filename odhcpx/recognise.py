from __future__ import annotations

import re
from pathlib import Path

# ═══════════════════════════════════════════════════════════════
# IS IT A CONFIGURATION OF THIS PRODUCT AT ALL?
# ═══════════════════════════════════════════════════════════════

# One setting that only such a configuration has is enough. A file without any
# is not graded: no finding in it would look like a hardened system.
_KNOWN = re.compile(r"""^\s*(?:subnet6?|shared-network|range6?|prefix6?|option|authoritative|not\s+authoritative|ddns-\w[\w-]*|(?:default|max|min|preferred|valid)-lease-time|lease-file-name|omapi-\w+|pool|host|group|class|key|zone|include|interface|AdvSendAdvert|\w*RtrAdvInterval|log-facility|next-server|filename|one-lease-per-client|deny|allow|failover)\b[^=\n]*[;{] | ^\s*(?:dhcp-[\w-]+|no-dhcp-[\w-]+|enable-\w+|tftp-[\w-]+|except-interface|listen-address|bind-\w+|conf-dir|conf-file|domain-needed|bogus-priv|no-resolv|no-hosts|no-poll|server|address|local|domain|expand-hosts|cache-size|log-[\w-]+|port|user|group|ra-param|pxe-[\w-]+|quiet-[\w-]+|interface|strict-order|resolv-file|addn-hosts|stop-dns-rebind|dnssec)\s*(?:=|$) | "(?:Dhcp4|Dhcp6|Control-agent|DhcpDdns|Logging)"\s*:""", re.I | re.M | re.X)
_LIMIT = 2_000_000


def why_unknown(path) -> str:
    """Reason why a file or directory cannot be graded, "" if it can."""
    path = Path(path)
    try:
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())[:2000]
    except OSError as e:
        return e.strerror or str(e)
    if not files:
        return "empty directory" if path.is_dir() else "not found"
    denied = ""
    for p in files:
        try:
            with open(p, "rb") as fh:
                text = fh.read(_LIMIT).decode("utf-8", "replace")
        except OSError as e:
            denied = e.strerror or str(e)
            continue
        if _KNOWN.search(text):
            return ""
    return denied or "no DHCP / router-advertisement setting in it"
