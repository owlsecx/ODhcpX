from __future__ import annotations

from .presence import path_exists
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple

from .audit_engine import run_audit
from .colour_design_system import C, color
from .discovery import discover
from .hardened_templates import TEMPLATES
from .report_exporters import EXPORTERS, report_to_sarif
from .report_renderer import render_summary
from .rule_catalog import RULES
from .ui_primitives import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# SELF-TEST / DEMO
# ═══════════════════════════════════════════════════════════════

_DEMO_SECRETS = ["U2hvcnRLZXk=", "KeaDbP@ss-Demo-77", "S2VhVHNpZ1NlY3JldERlbW8xMjM0NTY=",
                 "q8Jp0e3mXvGQnRkS1oU2ZbYtWc4LhAa9DfE7iN6sPrM=",
                 "Zx3vB8nM2qW7eR5tY1uI9oP4aS6dF0gH2jK8lL3cV5k=", "CaAdminDemoPw!42"]

_WEAK: Dict[str, Tuple[str, str]] = {
    "etc/dhcp/dhcpd.conf": ("dhcpd", """\
# deliberately weak dhcpd.conf (ODhcpX demo)
ddns-update-style interim;
allow client-updates;
allow unknown-clients;
allow bootp;
ignore-client-uids true;
one-lease-per-client false;
ping-check false;
max-lease-time 2592000;
lease-file-name "/tmp/dhcpd.leases";
omapi-port 7911;
include "/etc/dhcp/missing-extra.conf";
key "ddns" { algorithm hmac-md5; secret "U2hvcnRLZXk="; };
zone corp.example. { primary 10.0.0.53; }
option domain-name-servers 8.8.8.8, 10.0.0.53;
option wpad code 252 = text;
option wpad "http://10.0.0.66/wpad.dat";
next-server 10.0.0.9;
filename "pxelinux.0";
failover peer "fo" { primary; address 10.0.0.2; port 647; peer address 10.0.0.3; peer port 647; }
class "msft" {
  match if substring(option vendor-class-identifier, 0, 4) = "MSFT";
  execute("/tmp/hook.sh", option host-name);
}
on commit { execute("/usr/local/bin/notify-lease", "commit"); }
subnet 10.0.0.0 netmask 255.255.255.0 {
  range 10.0.0.1 10.0.0.250;
  option routers 192.168.50.1;
}
subnet 172.16.0.0 netmask 255.240.0.0 {
  range 172.16.0.10 172.31.255.250;
  option routers 172.16.0.1;
}
subnet 10.1.0.0 netmask 255.255.255.0 { range 10.1.1.10 10.1.1.20; }
subnet 10.5.0.0 netmask 255.255.0.0 { range 10.5.1.10 10.5.1.50; }
subnet 10.5.1.0 netmask 255.255.255.0 { range 10.5.1.20 10.5.1.30; }
shared-network "lonely" {
  subnet 10.2.0.0 netmask 255.255.255.0 { range 10.2.0.10 10.2.0.50; option routers 10.2.0.1; }
}
shared-network "mixed" {
  subnet 10.3.0.0 netmask 255.255.255.0 { range 10.3.0.10 10.3.0.50; option routers 10.3.0.1; }
  subnet 10.4.0.0 netmask 255.255.255.0 { range 10.4.0.10 10.4.0.50; option routers 10.4.0.1; }
}
host printer { hardware ethernet 00:aa:bb:cc:dd:ee; fixed-address 10.2.0.20; }
"""),
    "etc/kea/kea-dhcp4.conf": ("kea", """\
// deliberately weak Kea DHCPv4 config (ODhcpX demo)
{
  "Dhcp4": {
    "interfaces-config": { "interfaces": [ "*" ] },
    "control-socket": { "socket-type": "unix", "socket-name": "/tmp/kea4-ctrl-socket" },
    "hooks-libraries": [
      { "library": "/usr/lib/kea/hooks/libdhcp_run_script.so", "parameters": { "name": "/tmp/kea-hook.sh" } },
      { "library": "/usr/lib/kea/hooks/libdhcp_lease_cmds.so" },
      { "library": "hooks/libcustom.so" }
    ],
    "reservation-mode": "all",
    "multi-threading": { "enable-multi-threading": true, "thread-pool-size": 128, "packet-queue-size": 4096 },
    "lease-database": { "type": "mysql", "name": "kea", "host": "db.corp.example",
                        "user": "kea", "password": "KeaDbP@ss-Demo-77" },
    "valid-lifetime": 31536000,
    "dhcp-ddns": { "enable-updates": true },
    "option-data": [
      { "name": "domain-name-servers", "data": "1.1.1.1" },
      { "name": "wpad", "code": 252, "data": "http://192.168.10.66/wpad.dat" }
    ],
    "subnet4": [
      { "id": 1, "subnet": "192.168.10.0/24",
        "pools": [ { "pool": "192.168.10.1 - 192.168.10.254" }, { "pool": "192.168.20.10 - 192.168.20.20" } ],
        "option-data": [ { "name": "routers", "data": "192.168.10.1" } ],
        "reservations": [ { "hw-address": "00:11:22:33:44:77", "ip-address": "192.168.10.50" } ] },
      { "id": 2, "subnet": "192.168.30.0/24",
        "pools": [ { "pool": "192.168.30.10 - 192.168.30.20" } ],
        "option-data": [ { "name": "routers", "data": "10.99.0.1" } ] }
    ],
    "loggers": [ { "name": "kea-dhcp4", "severity": "DEBUG", "debuglevel": 99 } ]
  }
}
"""),
    "etc/kea/kea-dhcp6.conf": ("kea", """\
# weak Kea DHCPv6 (ODhcpX demo)
{ "Dhcp6": {
    "interfaces-config": { "interfaces": [ "eth1" ] },
    "lease-database": { "type": "memfile", "persist": false, "name": "/tmp/kea-leases6.csv" },
    "subnet6": [ { "id": 1, "subnet": "2001:db8:1::/64",
                   "pools": [ { "pool": "2001:db8:1::100 - 2001:db8:1::1ff" } ] } ]
} }
"""),
    "etc/kea/kea-ctrl-agent.conf": ("kea", """\
{ "Control-agent": {
    "http-host": "0.0.0.0", "http-port": 8000,
    "control-sockets": { "dhcp4": { "socket-type": "unix", "socket-name": "/tmp/kea4-ctrl-socket" } }
} }
"""),
    "etc/kea/kea-dhcp-ddns.conf": ("kea", """\
{ "DhcpDdns": {
    "ip-address": "0.0.0.0", "port": 53001,
    "tsig-keys": [ { "name": "d2key", "algorithm": "HMAC-MD5",
                     "secret": "S2VhVHNpZ1NlY3JldERlbW8xMjM0NTY=" } ],
    "forward-ddns": { "ddns-domains": [ { "name": "corp.example.",
                                          "dns-servers": [ { "ip-address": "10.0.0.53" } ] } ] }
} }
"""),
    "etc/kea/kea-ca-weakauth.conf": ("kea", """\
{ "Control-agent": {
    "http-host": "127.0.0.1", "http-port": 8001,
    "authentication": { "type": "basic", "clients": [ { "user": "admin", "password": "CaAdminDemoPw!42" } ] }
} }
"""),
    "etc/dnsmasq.conf": ("dnsmasq", """\
# deliberately weak dnsmasq (ODhcpX demo)
dhcp-range=10.50.0.1,10.50.255.250,255.255.0.0,infinite
dhcp-option=3,172.31.99.1
dhcp-option=6,9.9.9.9
dhcp-option=option:dns-server,10.50.0.53
dhcp-option=252,"http://10.50.0.66/wpad.dat"
dhcp-authoritative
enable-tftp
tftp-root=/tmp/tftp
dhcp-script=/tmp/lease-hook.sh
dhcp-leasefile=/tmp/dnsmasq.leases
user=root
dhcp-lease-max=100000
dhcp-sequential-ip
enable-ra
conf-file=/tmp/extra-dnsmasq.conf
"""),
    "etc/radvd.conf": ("radvd", """\
# deliberately weak radvd.conf (ODhcpX demo)
interface eth0 {
  AdvSendAdvert on;
  MinRtrAdvInterval 1;
  MaxRtrAdvInterval 2;
  AdvDefaultLifetime 65535;
  AdvDefaultPreference high;
  AdvLinkMTU 1000;
  prefix 2001:db8:1::/64 { AdvOnLink on; AdvAutonomous on;
                           AdvValidLifetime infinity; AdvPreferredLifetime infinity; };
  prefix 2001:db8:2::/56 { AdvAutonomous on; AdvValidLifetime 31536000; DeprecatePrefix on; };
  route 2001:db8:ffff::/48 { AdvRouteLifetime infinity; };
  RDNSS 2001:4860:4860::8888 { AdvRDNSSLifetime infinity; };
  DNSSL corp.example { AdvDNSSLLifetime infinity; };
};
interface eth1 {
  AdvSendAdvert on;
  AdvManagedFlag on;
  AdvDefaultLifetime 3600;
  prefix 2001:db8:3::/64 { DeprecatePrefix on; };
};
interface eth2 {
  AdvSendAdvert on;
  prefix 2001:db8:4::/64 { DeprecatePrefix on; };
};
"""),
}

_EXPECTED: List[str] = (
    [f"DHCPD-{i:03d}" for i in range(1, 32) if i != 17] +
    [f"KEA-{i:03d}" for i in range(1, 28)] +
    [f"DNSM-{i:03d}" for i in range(1, 22) if i != 3] +
    [f"RADVD-{i:03d}" for i in range(1, 18)] +
    ["GEN-001", "GEN-002", "GEN-003", "GEN-004"]
)


def _write_tree(root: Path, files: Dict[str, str]) -> None:
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
        os.chmod(p, 0o644)


def run_demo(verbose: bool = True) -> int:
    """Self-test: weak set must trigger every expected rule; hardened set ~clean; no secret leaks."""
    rc = 0
    tmp = Path(tempfile.mkdtemp(prefix="odhcpx-demo-"))
    try:
        weak_root, hard_root = tmp / "weak", tmp / "hardened"
        _write_tree(weak_root, {k: v[1] for k, v in _WEAK.items()})
        os.chmod(weak_root / "etc/radvd.conf", 0o666)          # GEN-001
        os.chmod(weak_root / "etc/kea/kea-dhcp4.conf", 0o644)  # GEN-002 (password + world-readable)
        _write_tree(hard_root, {rel: body for rel, body in TEMPLATES.values()})
        for rel in ("etc/dhcp/ddns.key",):
            os.chmod(hard_root / rel, 0o640)
        targets = [(srv, str(weak_root / rel)) for rel, (srv, _) in _WEAK.items()]
        weak = run_audit(targets, root=str(weak_root))
        if verbose:
            print_header("ODhcpX self-test — weak configuration set")
            render_summary(weak)
        got = {f["rule"] for f in weak["findings"]}
        missed = [r for r in _EXPECTED if r not in got]
        section("Detection coverage")
        if missed:
            err(f"Missed {len(missed)} expected detection(s): {', '.join(missed)}")
            rc = 3
        else:
            ok(f"All {len(_EXPECTED)} expected rules fired ({len(weak['findings'])} findings, "
               f"grade {weak['grade']})")
        unexpected_rules = sorted(set(RULES) - got)
        if unexpected_rules:
            info(f"Rules not exercised by weak set: {', '.join(unexpected_rules)}")
        # hardened via auto-discovery
        disc = discover(str(hard_root))
        hard = run_audit(disc, root=str(hard_root))
        if verbose:
            print_header("ODhcpX self-test — hardened templates (auto-discovered)")
            render_summary(hard)
        noisy = [f for f in hard["findings"] if f["severity"] != "info"]
        section("Hardened baseline")
        if len(disc) < 5:
            err(f"Discovery found only {len(disc)} of 5 hardened files")
            rc = 3
        if len(noisy) > 2:
            err(f"Hardened set produced {len(noisy)} non-info finding(s):")
            for f in noisy:
                print(f"      {f['rule']} {f['file']}:{f['line']} {f['evidence']}")
            rc = 3
        else:
            ok(f"Hardened set: {len(noisy)} non-info finding(s), grade {hard['grade']} "
               f"({len(disc)} files discovered)")
            for f in noisy:
                info(f"{f['rule']} {f['evidence']}")
        # secrets
        section("Secret-leak check")
        leaks = []
        for rep in (weak, hard):
            for name, (fn, _) in EXPORTERS.items():
                blob = fn(rep, "info")
                for s in _DEMO_SECRETS:
                    if s in blob:
                        leaks.append(f"{name}:{s[:4]}…")
        if leaks:
            err(f"Secrets leaked in exports: {', '.join(sorted(set(leaks)))}")
            rc = 3
        else:
            ok(f"No secrets in TXT/MD/JSON/CSV/SARIF exports ({len(_DEMO_SECRETS)} canaries)")
        # sarif sanity
        try:
            sj = json.loads(report_to_sarif(weak))
            assert sj["version"] == "2.1.0" and sj["runs"][0]["results"]
            ok(f"SARIF 2.1.0 valid JSON with {len(sj['runs'][0]['results'])} results")
        except (ValueError, AssertionError, KeyError) as e:
            err(f"SARIF self-check failed: {e}")
            rc = 3
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if not path_exists(tmp):
            info("Temporary demo files removed.")
    print()
    if rc == 0:
        ok(color("SELF-TEST PASSED", C.GREEN + C.BOLD))
    else:
        err("SELF-TEST FAILED")
    return rc
