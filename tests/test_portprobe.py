import asyncio
import struct

from portprobe import _services as svc
from portprobe import cli, udp


def test_parse_ssh_ftp_redis_banners():
    s = svc.parse_banner(b"SSH-2.0-OpenSSH_7.4\r\n", 22)
    assert (s["service"], s["product"], s["version"]) == ("ssh", "OpenSSH", "7.4")
    f = svc.parse_banner(b"220 (vsFTPd 3.0.3)\r\n", 21)
    assert (f["product"], f["version"]) == ("vsftpd", "3.0.3")
    assert svc.parse_banner(b"-ERR NOAUTH Authentication required.\r\n", 6379)["service"] == "redis"


def test_parse_http_server_and_title():
    h = svc.parse_http(b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n<html><title>It works</title>", False)
    assert (h["product"], h["version"], h["status"], h["title"]) == ("Apache httpd", "2.4.49", "200", "It works")


def test_bson_roundtrip():
    doc = {"a": 1, "b": "x", "c": {"d": True}, "e": 2 ** 40}
    assert svc.bson_decode(svc.bson_encode(doc)) == doc


def test_rdp_negotiation_response():
    assert svc.parse_rdp_neg(bytes.fromhex("030000130ed000001234000201080002000000"))["selected"] == 2


def test_mssql_version_names():
    assert svc.mssql_version(15, 0) == "2019"


def test_dns_version_bind_parser():
    q = udp._dns_version()
    txt = b"9.11.4"
    ans = b"\xc0\x0c" + struct.pack(">HHIH", 16, 3, 0, len(txt) + 1) + bytes([len(txt)]) + txt
    reply = q[:2] + b"\x84\x00" + struct.pack(">HHHH", 1, 1, 0, 0) + q[12:] + ans
    r = udp._parse_dns(reply)
    assert r["product"] == "ISC BIND" and r["version"] == "9.11.4"


def test_summary_column():
    assert cli.summary({"status": "200", "title": "Login"}) == "HTTP 200 · Login"
    assert cli.summary({"auth_required": False}) == "no authentication"


def test_identify_against_local_ssh_banner():
    async def go():
        async def handler(r, w):
            w.write(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n")
            await w.drain()
            await asyncio.sleep(0.5)
            w.close()
        srv = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        res = await svc.identify("127.0.0.1", port, 3, 1)
        srv.close()
        return res
    r = asyncio.run(go())
    assert r["service"] == "ssh" and r["product"] == "OpenSSH" and r["version"].startswith("8.9")


def test_from_hostsweep_scans_the_port_list_not_its_hint_ports(tmp_path):
    """HostSweep's open_ports are discovery hints: --from must scan the -p / default list on those hosts."""
    import json
    import socket
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    hs = tmp_path / "hosts.json"
    hs.write_text(json.dumps({"tool": "hostsweep", "results": [{"host": "127.0.0.1", "alive": True, "open_ports": [9]}]}))
    out = tmp_path / "scan.json"
    try:
        assert cli.main(["--from", str(hs), "-p", str(port), "--no-service", "-q", "-o", str(out), "--format", "json"]) == 0
    finally:
        srv.close()
    rows = json.loads(out.read_text())["results"]
    assert [(r["host"], r["port"]) for r in rows] == [("127.0.0.1", port)]


def test_ipmi_probe_is_channel_auth_capabilities():
    """The UDP 623 probe must be the IPMI request every BMC answers, and both reply types must parse."""
    from portprobe import udp as u
    pkt = u._ipmi()
    assert pkt[:4] == b"\x06\x00\xff\x07" and pkt[4] == 0 and pkt[-4] == 0x38      # RMCP IPMI class, cmd 0x38
    assert u._parse_ipmi(b"\x06\x00\xff\x07" + bytes(30))["service"] == "ipmi"
    assert u._parse_ipmi(b"\x06\x00\xff\x06" + bytes(12))["service"] == "ipmi"
    assert u._parse_ipmi(b"junk") is None
