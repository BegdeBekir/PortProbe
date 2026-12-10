"""UDP service probes: each sends the request a real client would send and recognises the answer.
UDP has no handshake, so only services that answer are reported (no "open|filtered" guessing)."""
from __future__ import annotations

import os
import socket
import struct
from typing import Callable, Optional

from . import _netbios as nb


def _dns_version() -> bytes:
    tid = os.urandom(2)
    q = b"\x07version\x04bind\x00" + struct.pack(">HH", 16, 3)  # TXT, CHAOS
    return tid + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0) + q


def _parse_dns(data: bytes) -> Optional[dict]:
    if len(data) < 12 or not data[2] & 0x80:
        return None
    rcode = data[3] & 0x0F
    ans = struct.unpack(">H", data[6:8])[0]
    out = {"service": "dns", "product": "", "version": "", "banner": ""}
    if ans and rcode == 0:
        txt = data.rsplit(b"\xc0\x0c", 1)[-1]
        if len(txt) > 11:
            ln = txt[10]
            out["banner"] = txt[11:11 + ln].decode("latin-1", "replace")
            low = out["banner"].lower()
            if "bind" in low or out["banner"][:1].isdigit():
                out["product"] = "ISC BIND" if out["banner"][:1].isdigit() or "bind" in low else ""
                out["version"] = out["banner"].split()[0] if out["banner"][:1].isdigit() else ""
            elif "dnsmasq" in low:
                out["product"], out["version"] = "dnsmasq", low.split("-", 1)[-1]
            elif "unbound" in low:
                out["product"], out["version"] = "Unbound", low.split()[-1]
    return out


def _ntp() -> bytes:
    return b"\x1b" + b"\x00" * 47


def _parse_ntp(data: bytes) -> Optional[dict]:
    if len(data) < 48:
        return None
    mode = data[0] & 0x7
    if mode not in (4, 5):
        return None
    return {"service": "ntp", "product": "", "version": "v%d" % ((data[0] >> 3) & 7), "banner": "stratum %d" % data[1]}


def _snmpv3_discovery() -> bytes:
    """SNMPv3 engine-ID discovery: unauthenticated by design and needs no community string."""
    def tlv(t, v):
        return bytes([t, len(v)]) + v
    msgid = tlv(0x02, b"\x01\x23\x45")
    header = tlv(0x30, msgid + tlv(0x02, b"\x00\xff\xe3") + tlv(0x04, b"\x04") + tlv(0x02, b"\x03"))
    usm = tlv(0x04, tlv(0x30, tlv(0x04, b"") + tlv(0x02, b"\x00") + tlv(0x02, b"\x00") + tlv(0x04, b"") + tlv(0x04, b"") + tlv(0x04, b"")))
    pdu = tlv(0xA0, tlv(0x02, b"\x01\x23\x46") + tlv(0x02, b"\x00") + tlv(0x02, b"\x00") + tlv(0x30, b""))
    scoped = tlv(0x30, tlv(0x04, b"") + tlv(0x04, b"") + pdu)
    return tlv(0x30, tlv(0x02, b"\x03") + header + usm + scoped)


def _parse_snmp(data: bytes) -> Optional[dict]:
    if not data or data[0] != 0x30:
        return None
    out = {"service": "snmp", "product": "", "version": "", "banner": "SNMPv3 discovery answered"}
    i = data.find(b"\x04", 20)
    # engine ID: the first OCTET STRING inside the USM parameters; enterprise number gives the vendor
    m = data.find(b"\x30", data.find(b"\x04", 10) + 2)
    if m > 0 and m + 4 < len(data) and data[m + 2] == 0x04:
        ln = data[m + 3]
        eid = data[m + 4:m + 4 + ln]
        if len(eid) >= 4:
            ent = struct.unpack(">I", eid[:4])[0] & 0x7FFFFFFF
            out["banner"] = "engine %s (enterprise %d%s)" % (eid.hex(), ent, " " + ENTERPRISES[ent] if ent in ENTERPRISES else "")
    return out if i > 0 else None


ENTERPRISES = {8072: "net-snmp", 9: "Cisco", 311: "Microsoft", 11: "HP", 2636: "Juniper", 12356: "Fortinet", 25461: "Palo Alto",
               14988: "MikroTik", 6876: "VMware", 674: "Dell", 4526: "Netgear", 2011: "Huawei", 1916: "Extreme"}


def _ipmi() -> bytes:
    # IPMI "Get Channel Authentication Capabilities" over RMCP (what nmap's ipmi-version sends): every BMC must answer it,
    # while many ignore the ASF presence ping.
    hdr = bytes([0x20, 0x06 << 2])
    body = bytes([0x81, 0x00, 0x38, 0x8E, 0x04])
    msg = hdr + bytes([(-sum(hdr)) & 0xFF]) + body + bytes([(-sum(body)) & 0xFF])
    return bytes.fromhex("0600ff07") + b"\x00" + b"\x00" * 8 + bytes([len(msg)]) + msg      # RMCP, auth none, seq / session 0


def _parse_ipmi(data: bytes) -> Optional[dict]:
    if len(data) >= 4 and data[0] == 0x06 and data[3] == 0x07:                       # IPMI reply
        return {"service": "ipmi", "product": "IPMI / BMC", "version": "", "banner": ""}
    if len(data) >= 4 and data[0] == 0x06 and data[3] == 0x06:                       # ASF presence pong
        return {"service": "ipmi", "product": "IPMI / BMC (RMCP)", "version": "", "banner": ""}
    return None


def _ssdp() -> bytes:
    return b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"


def _parse_ssdp(data: bytes) -> Optional[dict]:
    if not data.startswith(b"HTTP/1.1 200"):
        return None
    server = ""
    for ln in data.decode("latin-1").split("\r\n"):
        if ln.lower().startswith("server:"):
            server = ln.split(":", 1)[1].strip()
    return {"service": "ssdp", "product": "UPnP", "version": "", "banner": server}


def _mssql_browser() -> bytes:
    return b"\x02"


def _parse_mssql_browser(data: bytes) -> Optional[dict]:
    if len(data) < 4 or data[0] != 0x05:
        return None
    text = data[3:].decode("latin-1", "replace")
    parts = text.split(";")
    info = dict(zip(parts[0::2], parts[1::2]))
    return {"service": "mssql-browser", "product": "SQL Server Browser", "version": info.get("Version", ""),
            "banner": "instance %s, tcp %s" % (info.get("InstanceName", "?"), info.get("tcp", "?"))}


def _cldap() -> bytes:
    """Connectionless LDAP rootDSE query (answered by Active Directory domain controllers)."""
    from . import _services as s
    return s.ldap_rootdse_request(("dnsHostName", "defaultNamingContext", "domainFunctionality", "vendorName"))


def _parse_cldap(data: bytes) -> Optional[dict]:
    if not data or data[0] != 0x30:
        return None
    from . import _services as s
    attrs = s.parse_rootdse(data)
    ad = "domainFunctionality" in attrs
    samba = "samba" in str(attrs.get("vendorName", "")).lower()
    return {"service": "cldap", "product": ("Samba AD DC" if samba else "Active Directory") if ad else "LDAP", "version": "",
            "banner": attrs.get("dnsHostName", "")}


def _tftp() -> bytes:
    return b"\x00\x01" + b"portprobe-nonexistent.txt\x00octet\x00"


def _parse_tftp(data: bytes) -> Optional[dict]:
    if len(data) >= 4 and data[:2] in (b"\x00\x05", b"\x00\x03"):
        return {"service": "tftp", "product": "", "version": "", "banner": data[4:].split(b"\x00")[0].decode("latin-1", "replace")}
    return None


def _parse_nbns(data: bytes) -> Optional[dict]:
    r = nb.parse_nbstat(data)
    if not r:
        return None
    return {"service": "netbios-ns", "product": "NetBIOS", "version": "", "banner": "%s\\%s" % (r["domain"], r["computer"])}


PROBES: dict[int, tuple[Callable[[], bytes], Callable[[bytes], Optional[dict]]]] = {
    53: (_dns_version, _parse_dns), 69: (_tftp, _parse_tftp), 123: (_ntp, _parse_ntp),
    137: (lambda: nb.nbstat_request(), _parse_nbns), 161: (_snmpv3_discovery, _parse_snmp), 389: (_cldap, _parse_cldap),
    623: (_ipmi, _parse_ipmi), 1434: (_mssql_browser, _parse_mssql_browser), 1900: (_ssdp, _parse_ssdp),
}


def probe(host: str, port: int, timeout: float) -> Optional[dict]:
    if port not in PROBES:
        return None
    build, parse = PROBES[port]
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(build(), (host, port))
        data, _ = s.recvfrom(65535)
        return parse(data)
    except (OSError, socket.timeout, struct.error, IndexError, ValueError):
        return None
    finally:
        s.close()
