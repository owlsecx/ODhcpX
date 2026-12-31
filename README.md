<h1 align="center">🦉 ODhcpX</h1>

<p align="center"><b>Offline DHCP / IPv6-RA Server Configuration Auditor</b><br/>
ISC dhcpd · ISC Kea · dnsmasq · radvd · hardened templates · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ODhcpX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only configurations you own or are authorised to assess. ODhcpX is offline and read-only. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **ODhcpX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

ODhcpX reads DHCP and IPv6 Router-Advertisement server configurations straight
off disk — a live `/etc`, a mounted image, an extracted backup — and grades
them. It understands **ISC dhcpd**, **ISC Kea** (DHCPv4/v6, Control Agent, D2),
**dnsmasq** in DHCP mode and **radvd**, following `include` / `conf-file` /
`conf-dir` chains as it goes. Every finding carries a severity, a CWE, a MITRE
ATT&CK technique (T1557 / T1557.003 and friends), evidence (secrets masked) and
a concrete fix, rolled up into a 0–100 score and an A+…F grade.

---

## 💭 Why I built this

Rogue-DHCP and rogue-RA are still some of the quietest ways onto a network, and
the server side of the problem rarely gets a proper look. The misconfigurations
that enable it — a non-authoritative server, unsigned DDNS, an open OMAPI or Kea
control channel, an `execute()`/`dhcp-script` fed client data, infinite RA
lifetimes — live in four different config dialects with four different parsers.
I wanted one offline, dependency-free pass that speaks all four, masks secrets,
maps each issue to CWE/ATT&CK and spits out SARIF for CI. That's ODhcpX.

---

## ✨ Features

- **Four auditors** — ISC dhcpd (blocks, `include` following, DDNS/TSIG, OMAPI, failover, `execute()`/class hooks, ranges vs critical hosts), ISC Kea JSON (comment-tolerant: Dhcp4/Dhcp6/Control-agent/DhcpDdns, control sockets, risky hook libraries, open pools, HTTP API auth/TLS, DB credentials), dnsmasq DHCP mode (`conf-file`/`conf-dir` following, interface binding, TFTP, scripts), radvd (router/prefix lifetimes, RDNSS/DNSSL, intervals)
- **File-permission checks** — world-writable configs, scripts, sockets, lease files; secret readability
- **Mapping & scoring** — CWE + MITRE ATT&CK, severity, remediation, 0–100 score and A+…F grade
- **Auto-discovery** under a root (offline images / mounted rootfs / live `/`)
- **Secret masking** — keys and passwords never appear in output or exports
- **Exports** — HTML / TXT / Markdown / JSON / CSV / **SARIF 2.1.0**
- **Hardened templates** for all four daemons
- **Built-in self-test** (`--demo`) with a secret-leak check
- Interactive menu **+** non-interactive CLI, strictly **read-only**
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any DHCP / router-advertisement setting is refused instead of graded

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `ODhcpX` from the
[v2.0.0 release](https://github.com/owlsecx/ODhcpX/releases/tag/v2.0.0):

```bash
chmod +x ODhcpX
./ODhcpX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/ODhcpX.git
cd ODhcpX
python3 -m odhcpx --help        # run in place
pip install .                  # or install the `ODhcpX` command
```

---

## 🚀 Usage

```bash
ODhcpX                                                  # interactive menu
ODhcpX --dhcpd /etc/dhcp/dhcpd.conf                     # audit ISC dhcpd
ODhcpX --kea /etc/kea/kea-dhcp4.conf --kea /etc/kea/kea-ctrl-agent.conf
ODhcpX --dnsmasq /etc/dnsmasq.conf --radvd /etc/radvd.conf
ODhcpX --root /mnt/rootfs --format sarif -o odhcpx.sarif
ODhcpX --scan --min-severity medium --fail-on high      # exit 2 on a hit
ODhcpX --list-rules
ODhcpX --explain KEA-023
ODhcpX --template radvd > radvd.conf.hardened
ODhcpX --demo                                           # self-test (exit 3 on a miss)
ODhcpX --version
ODhcpX --root ./image -o report.html                # the file name decides the format
ODhcpX --root ./image --accept accepted.json        # known exceptions, see below
ODhcpX --root ./image --baseline old.json           # new and resolved findings
ODhcpX --compare old.json new.json -o diff.html     # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a DHCP / router-advertisement configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "DHCPD-007", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`odhcpx/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
ODhcpX.desktop
odhcpx/
odhcpx/__init__.py
odhcpx/__main__.py
odhcpx/audit_context.py
odhcpx/audit_engine.py
odhcpx/auditor_dhcpd.py
odhcpx/auditor_dnsmasq.py
odhcpx/auditor_kea.py
odhcpx/auditor_radvd.py
odhcpx/banner.py
odhcpx/brace_parser.py
odhcpx/cli_non_interactive_mode.py
odhcpx/colour_design_system.py
odhcpx/config.py
odhcpx/discovery.py
odhcpx/entry_point.py
odhcpx/export_helpers.py
odhcpx/finding_model.py
odhcpx/hardened_templates.py
odhcpx/identity_constants.py
odhcpx/interactive_modules.py
odhcpx/main_menu.py
odhcpx/network_helpers.py
odhcpx/report_exporters.py
odhcpx/report_renderer.py
odhcpx/rule_catalog.py
odhcpx/rule_views.py
odhcpx/scoring.py
odhcpx/secret_masking.py
odhcpx/self_test.py
odhcpx/accepted.py
odhcpx/compare.py
odhcpx/html_report.py
odhcpx/htmlkit.py
odhcpx/interrupt.py
odhcpx/recognise.py
odhcpx/view.py
odhcpx/ui_primitives.py
```

---

## 🔍 Transparency

ODhcpX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ODhcpX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
