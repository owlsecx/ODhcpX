from __future__ import annotations

from typing import Dict, Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════

TEMPLATES: Dict[str, Tuple[str, str]] = {
    "dhcpd": ("etc/dhcp/dhcpd.conf", """\
# ODhcpX hardened ISC dhcpd.conf template
authoritative;
log-facility local7;

# DDNS: server owns every name, updates signed with TSIG (key in separate 0640 file)
ddns-update-style standard;
ddns-domainname "corp.example.";
ddns-rev-domainname "in-addr.arpa.";
ignore client-updates;
update-optimization true;
include "/etc/dhcp/ddns.key";

zone corp.example. { primary 10.10.0.53; key ddns-key; }
zone 0.10.10.in-addr.arpa. { primary 10.10.0.53; key ddns-key; }

# OMAPI restricted by HMAC-SHA256 key (defined in ddns.key)
omapi-port 7911;
omapi-key omapi-key;

default-lease-time 3600;
max-lease-time 86400;
one-lease-per-client true;
ping-check true;
deny bootp;
lease-file-name "/var/lib/dhcp/dhcpd.leases";

option domain-name "corp.example";
option domain-name-servers 10.10.0.53;

subnet 10.10.0.0 netmask 255.255.255.0 {
  range 10.10.0.100 10.10.0.199;
  option routers 10.10.0.1;
}

host printer01 {
  hardware ethernet 00:11:22:33:44:55;
  fixed-address 10.10.0.20;
}
"""),
    "dhcpd-key": ("etc/dhcp/ddns.key", """\
# root:dhcpd 0640 — generated with: tsig-keygen -a hmac-sha256
key ddns-key {
  algorithm hmac-sha256;
  secret "q8Jp0e3mXvGQnRkS1oU2ZbYtWc4LhAa9DfE7iN6sPrM=";
};
key omapi-key {
  algorithm hmac-sha256;
  secret "Zx3vB8nM2qW7eR5tY1uI9oP4aS6dF0gH2jK8lL3cV5k=";
};
"""),
    "kea4": ("etc/kea/kea-dhcp4.conf", """\
// ODhcpX hardened Kea DHCPv4 template
{
  "Dhcp4": {
    "interfaces-config": { "interfaces": [ "eth1" ] },
    "authoritative": true,
    "control-socket": { "socket-type": "unix", "socket-name": "/run/kea/kea4-ctrl-socket" },
    "lease-database": { "type": "memfile", "persist": true,
                        "name": "/var/lib/kea/kea-leases4.csv", "lfc-interval": 3600 },
    "valid-lifetime": 3600,
    "max-valid-lifetime": 86400,
    "hooks-libraries": [],
    "option-data": [ { "name": "domain-name-servers", "data": "10.20.0.53" } ],
    "subnet4": [
      { "id": 1, "subnet": "10.20.0.0/24",
        "pools": [ { "pool": "10.20.0.100 - 10.20.0.199" } ],
        "option-data": [ { "name": "routers", "data": "10.20.0.1" } ],
        "reservations": [ { "hw-address": "00:11:22:33:44:66", "ip-address": "10.20.0.20" } ] }
    ],
    "loggers": [ { "name": "kea-dhcp4", "output_options": [ { "output": "syslog" } ],
                   "severity": "INFO" } ]
  }
}
"""),
    "kea-ca": ("etc/kea/kea-ctrl-agent.conf", """\
// ODhcpX hardened Kea Control Agent template
{
  "Control-agent": {
    "http-host": "127.0.0.1",
    "http-port": 8000,
    "authentication": {
      "type": "basic", "realm": "kea-control",
      "clients": [ { "user": "kea-admin", "password-file": "/etc/kea/kea-admin.pw" } ]
    },
    "control-sockets": {
      "dhcp4": { "socket-type": "unix", "socket-name": "/run/kea/kea4-ctrl-socket" }
    }
  }
}
"""),
    "dnsmasq": ("etc/dnsmasq.conf", """\
# ODhcpX hardened dnsmasq (DHCP mode) template
interface=eth1
bind-interfaces
no-dhcp-interface=eth0
dhcp-authoritative
dhcp-range=10.30.0.100,10.30.0.199,255.255.255.0,12h
dhcp-option=3,10.30.0.1
dhcp-option=6,10.30.0.53
dhcp-leasefile=/var/lib/misc/dnsmasq.leases
dhcp-lease-max=250
log-dhcp
"""),
    "radvd": ("etc/radvd.conf", """\
# ODhcpX hardened radvd template (pair with RA-Guard on access switches)
interface eth1 {
  AdvSendAdvert on;
  MinRtrAdvInterval 200;
  MaxRtrAdvInterval 600;
  AdvDefaultLifetime 1800;
  AdvOtherConfigFlag off;
  prefix 2001:db8:10::/64 {
    AdvOnLink on;
    AdvAutonomous on;
    AdvValidLifetime 86400;
    AdvPreferredLifetime 14400;
    DeprecatePrefix on;
  };
  RDNSS 2001:db8:10::53 { AdvRDNSSLifetime 1200; };
  DNSSL corp.example { AdvDNSSLLifetime 1200; };
};
"""),
}


def render_template(name: str) -> Optional[str]:
    if name == "all":
        return "\n".join(f"### {rel}\n{body}" for rel, body in TEMPLATES.values())
    t = TEMPLATES.get(name)
    return t[1] if t else None
