from __future__ import annotations

from .interactive_modules import module_compare
import sys
import time
from typing import List, Tuple

from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .identity_constants import __website__
from .interactive_modules import (
    module_about, module_demo, module_dhcpd, module_discover, module_dnsmasq,
    module_explain, module_kea, module_last, module_radvd, module_rules,
    module_scan, module_settings, module_templates,
)
from .rule_catalog import RULES
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MAIN MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS: List[Tuple[str, str, str, str]] = [
    ("1", C.GREEN,   "Audit dhcpd.conf",      "ISC DHCP server"),
    ("2", C.GREEN,   "Audit Kea JSON",        "dhcp4 / dhcp6 / ctrl-agent / ddns"),
    ("3", C.GREEN,   "Audit dnsmasq",         "DHCP mode + TFTP + scripts"),
    ("4", C.GREEN,   "Audit radvd.conf",      "IPv6 Router Advertisements"),
    ("5", C.CYAN,    "Auto-discover root",    "offline image / mounted rootfs"),
    ("6", C.CYAN,    "Scan this system",      "read-only scan of /etc"),
    ("7", C.MAGENTA, "Rule catalog",          f"{len(RULES)} rules · CWE · ATT&CK"),
    ("8", C.MAGENTA, "Explain rule",          "details + remediation"),
    ("9", C.MAGENTA, "Hardened templates",    "secure baseline configs"),
    ("L", C.BLUE,    "Last report",           "re-display / export"),
    ("D", C.BLUE,    "Demo / self-test",      "weak vs hardened sets"),
    ("C", C.BLUE,    "Compare reports",       "what is new, what was resolved"),
    ("S", C.YELLOW,  "Settings",              ""),
    ("A", C.YELLOW,  "About",                 ""),
    ("X", C.RED,     "Exit",                  ""),
]

_DISPATCH = {
    "1": module_dhcpd, "2": module_kea, "3": module_dnsmasq, "4": module_radvd,
    "5": module_discover, "6": module_scan, "7": module_rules, "8": module_explain,
    "9": module_templates, "L": module_last, "D": module_demo, "C": module_compare, "S": module_settings,
    "A": module_about,
}


def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print(); sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
