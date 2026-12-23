"""Packet layer of the network detector: pcap / pcapng reader, packet parser and a pcap writer (test fixtures).

Pure Python standard library on purpose: the same code runs on a Raspberry Pi 5 (live capture through an AF_PACKET
socket, see sentinel/), on a PC (pcap files) and is ported line by line to Kotlin for the phone
(android/.../threat/net/). No payload is kept: only the header fields the detectors use, plus the DNS question
name (DNS tunnelling / DGA checks) and a few cleartext-login markers.

Pkt fields
  ts         capture time, seconds (float)
  wire_len   frame length on the wire
  l3         "ip4" | "ip6" | "arp" | None
  src, dst   IP address strings (ARP: sender / target protocol address)
  proto      6 TCP, 17 UDP, 1 ICMP, 58 ICMPv6, other IP protocol numbers, 0 for ARP
  sport, dport
  flags      TCP flags byte (FIN 0x01 SYN 0x02 RST 0x04 PSH 0x08 ACK 0x10 URG 0x20 ECE 0x40 CWR 0x80)
  win        TCP window (as sent, unscaled)
  hdr_len    transport header length (TCP data offset * 4, UDP 8, ICMP 8)
  payload    transport payload length in bytes (what CICFlowMeter calls the packet length)
  ttl        IPv4 TTL / IPv6 hop limit
  icmp_type  ICMP / ICMPv6 type, else -1
  arp_op     1 request, 2 reply (ARP only); src_mac / dst_mac: Ethernet (or ARP sender) MAC, "" if unknown
  dns        (qname, is_response, rcode, qtype) for DNS over UDP/TCP port 53 / 5353, else None
  cleartext  "telnet" | "ftp_user" | "http_basic" | "" : a login sent without encryption (seen in the payload head)
"""
import struct
from dataclasses import dataclass

LINKTYPE_NULL, LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_SLL, LINKTYPE_SLL2 = 0, 1, 101, 113, 276
LINKTYPE_IPV4, LINKTYPE_IPV6, LINKTYPE_RAW_OLD = 228, 229, 12

FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80
DNS_PORTS = (53, 5353)


@dataclass(slots=True)
class Pkt:
    ts: float
    wire_len: int
    l3: str | None = None
    src: str = ""
    dst: str = ""
    proto: int = 0
    sport: int = 0
    dport: int = 0
    flags: int = 0
    win: int = 0
    hdr_len: int = 0
    payload: int = 0
    ttl: int = 0
    icmp_type: int = -1
    arp_op: int = 0
    src_mac: str = ""
    dst_mac: str = ""
    dns: tuple | None = None
    cleartext: str = ""


class PcapError(ValueError):
    pass


# ------------------------------------------------------------------------------------------------- addresses
def ip4(b):
    return f"{b[0]}.{b[1]}.{b[2]}.{b[3]}"


def ip6(b):
    """RFC 5952 text form (lower case, longest zero run compressed), same as Python's ipaddress."""
    words = [(b[i] << 8) | b[i + 1] for i in range(0, 16, 2)]
    best, cur = (-1, 0), (-1, 0)
    for i, w in enumerate(words):
        if w == 0:
            cur = (cur[0], cur[1] + 1) if cur[0] >= 0 else (i, 1)
            if cur[1] > best[1]:
                best = cur
        else:
            cur = (-1, 0)
    if best[1] < 2:
        return ":".join(f"{w:x}" for w in words)
    head = ":".join(f"{w:x}" for w in words[:best[0]])
    tail = ":".join(f"{w:x}" for w in words[best[0] + best[1]:])
    return head + "::" + tail


def mac(b):
    return ":".join(f"{x:02x}" for x in b)


# ------------------------------------------------------------------------------------------------- DNS
def _dns_name(buf, off, depth=0):
    labels, jumped, end = [], False, off
    while off < len(buf) and depth < 20:
        n = buf[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(buf):
                return None, off
            ptr = ((n & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                end = off + 2
            jumped, off, depth = True, ptr, depth + 1
            continue
        if off + 1 + n > len(buf):
            return None, off
        labels.append(buf[off + 1:off + 1 + n].decode("latin-1"))
        off += 1 + n
    return ".".join(labels).lower(), (end if jumped else off)


def parse_dns(buf):
    """(qname, is_response, rcode, qtype) of the first question, or None."""
    if len(buf) < 12:
        return None
    flags, qd = struct.unpack_from("!HH", buf, 2)
    if qd < 1:
        return None
    name, off = _dns_name(buf, 12)
    if name is None or off + 4 > len(buf):
        return None
    qtype = struct.unpack_from("!H", buf, off)[0]
    return name, bool(flags & 0x8000), flags & 0x000F, qtype


def _cleartext(dport, sport, data):
    if not data:
        return ""
    head = data[:64]
    if 23 in (dport, sport) and dport == 23 and len(data) > 0:
        return "telnet"
    if dport == 21 and head[:5].upper() == b"USER ":
        return "ftp_user"
    if dport in (80, 8080, 8000) and b"\r\nauthorization: basic " in data[:2048].lower():
        return "http_basic"
    return ""


# ------------------------------------------------------------------------------------------------- parser
def parse(ts, data, linktype, wire_len=None):
    """One captured frame -> Pkt (l3 None if it is not IPv4 / IPv6 / ARP)."""
    p = Pkt(ts=ts, wire_len=wire_len if wire_len is not None else len(data))
    off, eth = 0, None
    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            return p
        p.dst_mac, p.src_mac = mac(data[0:6]), mac(data[6:12])
        eth, off = struct.unpack_from("!H", data, 12)[0], 14
        while eth in (0x8100, 0x88A8, 0x9100) and off + 4 <= len(data):      # VLAN tags
            eth, off = struct.unpack_from("!H", data, off + 2)[0], off + 4
    elif linktype == LINKTYPE_SLL:
        if len(data) < 16:
            return p
        if struct.unpack_from("!H", data, 4)[0] == 6:
            p.src_mac = mac(data[6:12])
        eth, off = struct.unpack_from("!H", data, 14)[0], 16
    elif linktype == LINKTYPE_SLL2:
        if len(data) < 20:
            return p
        eth, off = struct.unpack_from("!H", data, 0)[0], 20
        if data[11] == 6:
            p.src_mac = mac(data[12:18])
    elif linktype == LINKTYPE_NULL:
        if len(data) < 4:
            return p
        fam = struct.unpack_from("<I", data, 0)[0]
        if fam > 0xFFFF:
            fam = struct.unpack_from(">I", data, 0)[0]
        eth, off = (0x0800 if fam == 2 else 0x86DD if fam in (10, 24, 28, 30) else 0), 4
    elif linktype in (LINKTYPE_RAW, LINKTYPE_RAW_OLD, LINKTYPE_IPV4, LINKTYPE_IPV6):
        if not data:
            return p
        eth = 0x0800 if data[0] >> 4 == 4 else 0x86DD if data[0] >> 4 == 6 else 0
    else:
        return p

    if eth == 0x0806:
        return _arp(p, data, off)
    if eth == 0x0800:
        return _ipv4(p, data, off)
    if eth == 0x86DD:
        return _ipv6(p, data, off)
    return p


def _arp(p, data, off):
    if off + 28 > len(data):
        return p
    htype, ptype, hlen, plen, op = struct.unpack_from("!HHBBH", data, off)
    if ptype != 0x0800 or hlen != 6 or plen != 4:
        return p
    p.l3, p.arp_op = "arp", op
    p.src_mac = mac(data[off + 8:off + 14])
    p.src = ip4(data[off + 14:off + 18])
    p.dst_mac = mac(data[off + 18:off + 24])
    p.dst = ip4(data[off + 24:off + 28])
    return p


def _ipv4(p, data, off):
    if off + 20 > len(data):
        return p
    vihl = data[off]
    ihl = (vihl & 0x0F) * 4
    if vihl >> 4 != 4 or ihl < 20:
        return p
    total = struct.unpack_from("!H", data, off + 2)[0]
    frag = struct.unpack_from("!H", data, off + 6)[0]
    p.l3, p.ttl, p.proto = "ip4", data[off + 8], data[off + 9]
    p.src, p.dst = ip4(data[off + 12:off + 16]), ip4(data[off + 16:off + 20])
    if frag & 0x1FFF:                       # non-first fragment: no transport header
        return p
    end = min(len(data), off + total) if total >= ihl else len(data)
    ip_payload = total - ihl if total >= ihl else len(data) - off - ihl
    return _l4(p, data, off + ihl, end, ip_payload)


def _ipv6(p, data, off):
    if off + 40 > len(data):
        return p
    plen = struct.unpack_from("!H", data, off + 4)[0]
    nxt, p.ttl = data[off + 6], data[off + 7]
    p.l3 = "ip6"
    p.src, p.dst = ip6(data[off + 8:off + 24]), ip6(data[off + 24:off + 40])
    cur, end = off + 40, min(len(data), off + 40 + plen)
    remaining = plen
    for _ in range(8):                      # extension headers
        if nxt in (0, 43, 60) and cur + 8 <= len(data):
            n = (data[cur + 1] + 1) * 8
            nxt, cur, remaining = data[cur], cur + n, remaining - n
        elif nxt == 44 and cur + 8 <= len(data):
            frag_off = struct.unpack_from("!H", data, cur + 2)[0] >> 3
            nxt, cur, remaining = data[cur], cur + 8, remaining - 8
            if frag_off:
                p.proto = nxt
                return p
        else:
            break
    p.proto = nxt
    return _l4(p, data, cur, end, remaining)


def _l4(p, data, off, end, ip_payload):
    if p.proto == 6 and off + 20 <= len(data):
        p.sport, p.dport, _, _, doff, p.flags, p.win = struct.unpack_from("!HHIIBBH", data, off)
        p.hdr_len = (doff >> 4) * 4
        p.payload = max(0, ip_payload - p.hdr_len)
        body = data[off + p.hdr_len:end]
        if p.payload:
            if (p.sport in DNS_PORTS or p.dport in DNS_PORTS) and len(body) > 2:
                p.dns = parse_dns(body[2:])
            p.cleartext = _cleartext(p.dport, p.sport, body)
    elif p.proto == 17 and off + 8 <= len(data):
        p.sport, p.dport = struct.unpack_from("!HH", data, off)
        p.hdr_len = 8
        p.payload = max(0, ip_payload - 8)
        if p.sport in DNS_PORTS or p.dport in DNS_PORTS:
            p.dns = parse_dns(data[off + 8:end])
    elif p.proto in (1, 58) and off + 4 <= len(data):
        p.icmp_type = data[off]
        p.hdr_len = 8
        p.payload = max(0, ip_payload - 8)
    return p


# ------------------------------------------------------------------------------------------------- files
def read_frames(path_or_bytes, limit=None):
    """Yield (ts, frame bytes, linktype, wire_len) from a pcap or pcapng file. Raises PcapError on an unknown format."""
    if isinstance(path_or_bytes, (bytes, bytearray)):
        buf = bytes(path_or_bytes)
    else:
        with open(path_or_bytes, "rb") as f:
            buf = f.read()
    if len(buf) < 24:
        raise PcapError("file too short for a capture")
    magic = buf[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _frames_pcapng(buf, limit)
        return
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    else:
        raise PcapError("not a pcap or pcapng file")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack_from(e + "I", buf, 20)[0] & 0x0FFFFFFF
    off, n, div = 24, 0, (1e9 if nano else 1e6)
    while off + 16 <= len(buf):
        sec, frac, incl, orig = struct.unpack_from(e + "IIII", buf, off)
        off += 16
        if incl > 262144 or off + incl > len(buf):
            break
        yield sec + frac / div, buf[off:off + incl], linktype, orig
        off += incl
        n += 1
        if limit and n >= limit:
            return


def read_pcap(path_or_bytes, limit=None):
    """Yield Pkt from a pcap or pcapng file (path or bytes). Raises PcapError on an unknown format."""
    for ts, frame, lt, orig in read_frames(path_or_bytes, limit):
        yield parse(ts, frame, lt, orig)


def _frames_pcapng(buf, limit):
    off, n, e = 0, 0, "<"
    ifaces = []                     # (linktype, ts divisor)
    while off + 12 <= len(buf):
        btype = struct.unpack_from(e + "I", buf, off)[0]
        if btype == 0x0A0D0D0A:     # section header: byte order from the BOM
            bom = buf[off + 8:off + 12]
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            ifaces = []
        blen = struct.unpack_from(e + "I", buf, off + 4)[0]
        if blen < 12 or off + blen > len(buf):
            break
        body = buf[off + 8:off + blen - 4]
        if btype == 1 and len(body) >= 8:                       # interface description
            lt = struct.unpack_from(e + "H", body, 0)[0]
            div = 1e6
            o = 8
            while o + 4 <= len(body):                           # options: if_tsresol
                code, ln = struct.unpack_from(e + "HH", body, o)
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    r = body[o + 4]
                    div = float(2 ** (r & 0x7F)) if r & 0x80 else float(10 ** r)
                o += 4 + ((ln + 3) & ~3)
            ifaces.append((lt, div))
        elif btype == 6 and len(body) >= 20:                    # enhanced packet
            iid, th, tl, incl, orig = struct.unpack_from(e + "IIIII", body, 0)
            lt, div = ifaces[iid] if iid < len(ifaces) else (LINKTYPE_ETHERNET, 1e6)
            yield ((th << 32) | tl) / div, body[20:20 + incl], lt, orig
            n += 1
        elif btype == 3 and len(body) >= 4:                     # simple packet (no timestamp)
            orig = struct.unpack_from(e + "I", body, 0)[0]
            lt = ifaces[0][0] if ifaces else LINKTYPE_ETHERNET
            yield 0.0, body[4:4 + orig], lt, orig
            n += 1
        off += blen
        if limit and n >= limit:
            return


class PcapWriter:
    """Minimal little-endian microsecond pcap writer (Ethernet), for test fixtures and the Sentinel's evidence clips."""

    def __init__(self, path, linktype=LINKTYPE_ETHERNET):
        self.f = open(path, "wb")
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype))

    def write(self, ts, frame):
        sec = int(ts)
        usec = int(round((ts - sec) * 1e6))
        if usec >= 1_000_000:
            sec, usec = sec + 1, usec - 1_000_000
        self.f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)

    def close(self):
        self.f.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()
