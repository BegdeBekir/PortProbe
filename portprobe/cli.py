"""PortProbe — fast TCP connect scan, service / product / version identification and UDP service probes."""
from __future__ import annotations

import asyncio
import functools
import ipaddress

from . import __version__
from . import _core as core
from . import _services as svc
from . import udp


async def connect(t: core.Target, timeout: float) -> bool:
    try:
        _, w = await core.tcp_open(t.host, t.port, timeout)
    except (OSError, asyncio.TimeoutError):
        return False
    await core.close(w)
    return True


async def fingerprint(t: core.Target, timeout: float) -> dict:
    info = await svc.identify(t.host, t.port, timeout)
    row = {"host": t.host, "port": t.port, "proto": "tcp"}
    row.update(info)
    return row


def udp_probe(t: core.Target, timeout: float) -> dict | None:
    info = udp.probe(t.host, t.port, timeout)
    if not info:
        return None
    row = {"host": t.host, "port": t.port, "proto": "udp", "tls": False}
    row.update(info)
    return row


def summary(row: dict) -> str:
    bits = []
    for k in ("title", "app", "powered_by", "naming_context", "cert_subject", "comment", "security"):
        if row.get(k):
            bits.append(str(row[k]))
    if row.get("auth_required") is False:
        bits.append("no authentication")
    elif row.get("auth_required") is True:
        bits.append("authentication required")
    if row.get("status"):
        bits.insert(0, "HTTP " + row["status"])
    if not bits and row.get("banner") and not row.get("product"):
        bits.append(row["banner"])
    return " · ".join(bits)


async def run(args) -> int:
    if args.ports:
        ports = core.parse_ports(args.ports)
    elif args.all_ports:
        ports = list(range(1, 65536))
    elif args.quick:
        ports = svc.QUICK_PORTS
    else:
        ports = svc.TOP_PORTS
    base = core.build_targets(args)
    # Hosts read with --from are scanned on the port list (default or -p): the ports another tool saw open (HostSweep's
    # discovery ports) are only a hint, never the scope of a port scan.
    from_hosts = {t.host for f in (args.from_results or []) for t in core.targets_from_results(f)}
    if from_hosts:
        base = list(dict.fromkeys(core.Target(t.host) if t.host in from_hosts else t for t in base))
    targets = core.with_ports(base, ports)
    hosts = {t.host for t in targets}
    report = core.Report("portprobe", __version__, targets=len(hosts))
    core.info("portprobe: %d host(s) × %d port(s) = %d TCP connects" % (len(hosts), len(ports), len(targets)), args.quiet)
    states = await core.run_all(targets, functools.partial(connect, timeout=args.connect_timeout), args.concurrency, args.rate,
                                not args.quiet, "tcp")
    open_t = [t for t, ok in zip(targets, states) if ok]
    rows: list = []
    if args.no_service:
        rows = [{"host": t.host, "port": t.port, "proto": "tcp", "service": svc.PORT_HINTS.get(t.port, "")} for t in open_t]
    else:
        core.info("portprobe: %d open port(s), identifying services" % len(open_t), args.quiet)
        res = await core.run_all(open_t, functools.partial(fingerprint, timeout=args.timeout), min(args.concurrency, 64), 0,
                                 not args.quiet, "services")
        rows = [r for r in res if r]
    if args.udp:
        uports = core.parse_ports(args.udp_ports)
        ut = core.with_ports([core.Target(h) for h in sorted(hosts)], uports)
        res = await core.run_all(ut, functools.partial(udp_probe, timeout=args.timeout), min(args.concurrency, 64), args.rate,
                                 not args.quiet, "udp")
        rows += [r for r in res if r]
    for r in rows:
        r["info"] = summary(r)
    rows.sort(key=lambda r: (_hkey(r["host"]), r["proto"], r["port"]))
    report.results = rows
    core.write_report(report, args, COLUMNS)
    return 0


def _hkey(h: str):
    try:
        ip = ipaddress.ip_address(h)
        return (0, ip.version, int(ip), "")
    except ValueError:
        return (1, 0, 0, h)


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("proto", "PROTO"), ("service", "SERVICE"), ("product", "PRODUCT"),
           ("version", "VERSION"), ("tls", "TLS"), ("info", "INFO")]


def parser():
    p = core.base_parser("portprobe", "TCP connect scan with service, product and version identification; optional UDP "
                         "service probes (DNS, NTP, SNMPv3, NetBIOS, CLDAP, IPMI, SSDP, TFTP, SQL Browser).", __version__,
                         epilog="examples:\n  portprobe 10.0.0.0/24                 # ~250 most useful ports\n"
                                "  portprobe 10.0.0.5 -p 1-65535 -c 1000\n  portprobe --from hosts.json --quick --udp -o ports.json")
    g = p.add_argument_group("ports")
    g.add_argument("-p", "--ports", help="ports, e.g. 22,80,443,8000-8100")
    g.add_argument("--quick", action="store_true", help="only the %d most common ports" % len(svc.QUICK_PORTS))
    g.add_argument("--all-ports", action="store_true", help="all 65535 TCP ports")
    g.add_argument("--connect-timeout", type=float, default=1.5, help="TCP connect timeout (default %(default)s)")
    g.add_argument("--no-service", action="store_true", help="only report open ports, no service identification")
    g.add_argument("--udp", action="store_true", help="also run the UDP service probes")
    g.add_argument("--udp-ports", default=",".join(map(str, sorted(udp.PROBES))), help="UDP ports to probe (default %(default)s)")
    p.set_defaults(concurrency=500)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
