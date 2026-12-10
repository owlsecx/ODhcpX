# ODhcpX — Offline DHCP / IPv6-RA Server Configuration Auditor
# Reads DHCP and IPv6 Router-Advertisement server configs off disk —
# ISC dhcpd, ISC Kea (DHCPv4/v6, Control Agent, D2), dnsmasq in DHCP
# mode and radvd — following include / conf-file / conf-dir chains.
# Detects rogue-DHCP / rogue-RA enabling misconfigurations, unsafe
# hooks and scripts, unauthenticated control channels, weak TSIG/OMAPI
# keys and dangerous file placement, mapping each finding to CWE and
# MITRE ATT&CK, with a score, an A+…F grade and SARIF 2.1.0 export.
# Strictly read-only. Standard library only.

__version__ = "1.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
