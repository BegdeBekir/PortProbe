# PortProbe

[![CI](https://github.com/BegdeBekir/PortProbe/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/PortProbe/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Fast TCP connect scanner with service and version identification, plus safe UDP service probes.**

PortProbe finds open ports and tells you what is listening: product and version from banners and protocol handshakes,
not just the port number. It speaks the first packet of SSH, FTP, SMTP, POP3, IMAP, HTTP(S), TLS, SMB, RDP, LDAP, MSSQL,
MySQL, PostgreSQL, Redis, MongoDB, Memcached, VNC, telnet, rsync and more. UDP mode sends one valid request per service
(DNS, SNMP, NTP, NetBIOS, CLDAP, IPMI, TFTP, SQL Browser, SSDP) instead of empty packets.

Step **2** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `open port` | info | TCP port accepted a connection |
| `service` | info | Protocol, product and version identified from the handshake or banner |
| `udp service` | info | A UDP service answered a protocol-correct request (e.g. SNMPv3 engine id, DNS version.bind) |

## How it works

A TCP connect scan (no raw sockets, works without admin rights on Windows and Linux) feeds every open port to a
fingerprinting stage that first waits for a banner, then sends the probe that matches the port, and falls back to HTTP
and TLS. The result keeps the raw banner as evidence.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/PortProbe
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/PortProbe/releases/latest) and `pip install` it. Without installing: `python -m portprobe …` from a checkout.

## Usage

```bash
# top ~260 ports on a subnet
portprobe 10.0.0.0/24

# chosen ports, from HostSweep's live hosts
portprobe --from hosts.json -p 21,22,80,443,445,1433,3389 -o scan.json

# everything, including UDP services
portprobe 10.0.0.5 --all-ports --udp
```

### Tool options

| Option | Meaning |
|---|---|
| `-p LIST` | ports, e.g. `22,80,8000-8100` |
| `--quick` | only the most common ports |
| `--all-ports` | all 65535 TCP ports |
| `--connect-timeout SEC` | TCP connect timeout (default 1.5) |
| `--no-service` | open ports only, no fingerprinting |
| `--udp / --udp-ports LIST` | UDP service probes |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
hostsweep 10.0.0.0/16 -o hosts.json
portprobe --from hosts.json -o scan.json
legacywindows --from scan.json
```

## Safety

Connect scan and standard protocol greetings only. No exploit payloads, no authentication attempts.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. PortProbe identified 33 services with correct products and versions.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | **PortProbe** | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |

## License

MIT — see [LICENSE](LICENSE).
