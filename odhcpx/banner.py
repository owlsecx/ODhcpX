from __future__ import annotations

from .colour_design_system import C, color, terminal_width
from .identity_constants import __author__, __version__, __website__


def banner() -> None:
    w = terminal_width()
    art = r"""
  ██████╗ ██████╗ ██╗  ██╗ ██████╗██████╗ ██╗  ██╗
 ██╔═══██╗██╔══██╗██║  ██║██╔════╝██╔══██╗╚██╗██╔╝
 ██║   ██║██║  ██║███████║██║     ██████╔╝ ╚███╔╝
 ██║   ██║██║  ██║██╔══██║██║     ██╔═══╝  ██╔██╗
 ╚██████╔╝██████╔╝██║  ██║╚██████╗██║     ██╔╝ ██╗
  ╚═════╝ ╚═════╝ ╚═╝  ╚═╝ ╚═════╝╚═╝     ╚═╝  ╚═╝"""
    print(color(art, C.CYAN))
    print(color(f"  Offline DHCP / IPv6-RA Server Configuration Auditor  v{__version__}", C.MAGENTA + C.BOLD))
    print(color("  dhcpd │ Kea │ dnsmasq │ radvd │ Rogue-DHCP │ Grade │ SARIF", C.WHITE))
    print()
    print(
        color("  Author  : ", C.DIM) + color(__author__, C.CYAN) +
        color("   │   Website : ", C.DIM) + color(__website__, C.CYAN)
    )
    print(color("─" * min(w, 70), C.CYAN))
    print()
