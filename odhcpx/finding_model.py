from __future__ import annotations

from typing import Dict, List

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]
_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_SEV_PENALTY: Dict[str, int] = {
    "critical": 25, "high": 12, "medium": 6, "low": 2, "info": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]",
}

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note",
}

SERVERS: Dict[str, str] = {
    "dhcpd":   "ISC dhcpd",
    "kea":     "ISC Kea",
    "dnsmasq": "dnsmasq (DHCP)",
    "radvd":   "radvd (IPv6 RA)",
    "general": "General / filesystem",
}

T_DHCP = "T1557.003"   # Adversary-in-the-Middle: DHCP Spoofing
T_AITM = "T1557"       # Adversary-in-the-Middle (rogue RA / IPv6)
T_EXEC = "T1059.004"   # Command and Scripting Interpreter: Unix Shell
T_PERS = "T1543"       # Create or Modify System Process
T_CRED = "T1552.001"   # Unsecured Credentials: Credentials In Files
T_HIJK = "T1574"       # Hijack Execution Flow
T_SVC  = "T1190"       # Exploit Public-Facing Application
T_DOS  = "T1499"       # Endpoint Denial of Service
T_DNS  = "T1584.002"   # Compromise Infrastructure: DNS Server


def sev_ge(a: str, b: str) -> bool:
    return _SEV_RANK.get(a, 0) >= _SEV_RANK.get(b, 0)


def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))
