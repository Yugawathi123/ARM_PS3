"""Synthetic captures for tests, demos and the Kotlin parity goldens: real Ethernet/IPv4 frames written as pcap.

These are NOT used to measure accuracy (that is CIC-IDS2017, see ml/network_model/). They check that each rule fires
on the behaviour it describes and stays quiet on ordinary home traffic, and that Python and Kotlin agree.
Deterministic: every scenario takes a seed.

    .venv/bin/python -m core.network.synth OUTDIR       # writes one .pcap per scenario
"""
import random
import struct
import sys
from pathlib import Path

from core.network.packets import PcapWriter, SYN, ACK, FIN, RST, PSH

GW, GW_MAC = "192.168.1.1", "a4:91:b1:00:00:01"
LAN = "192.168.1."
PUBLIC = ["142.250.183.4", "157.240.16.35", "13.107.42.14", "104.16.132.229", "23.205.214.67", "52.95.120.40",
          "151.101.1.140", "35.186.224.25"]
NAMES = ["www.google.com", "graph.facebook.com", "outlook.office.com", "www.cloudflare.com", "www.amazon.in",
         "api.swiggy.com", "www.hdfcbank.com", "i.ytimg.com", "web.whatsapp.com", "mtalk.google.com"]


def _mac_b(m):
    return bytes(int(x, 16) for x in m.split(":"))


def _ip_b(ip):
    return bytes(int(x) for x in ip.split("."))


def mac_of(ip):
    last = int(ip.split(".")[-1]) if ip.startswith(LAN) else 254
    return GW_MAC if ip == GW else f"02:00:00:00:01:{last:02x}"


def eth(src_mac, dst_mac, etype, body):
    return _mac_b(dst_mac) + _mac_b(src_mac) + struct.pack("!H", etype) + body


def ipv4(src, dst, proto, l4, ttl=64):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0x4000, ttl, proto, 0, _ip_b(src), _ip_b(dst))
    return hdr + l4


def tcp(sport, dport, seq, ack, flags, win=64240, payload=b""):
    return struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, win, 0, 0) + payload


def udp(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def icmp(typ, payload=b"\x00" * 32):
    return struct.pack("!BBHHH", typ, 0, 0, 1, 1) + payload


def dns_msg(qid, name, response=False, rcode=0, answer_ip=None):
    flags = (0x8180 | rcode) if response else 0x0100
    an = 1 if (response and answer_ip and rcode == 0) else 0
    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00" + struct.pack("!HH", 1, 1)
    out = struct.pack("!HHHHHH", qid, flags, 1, an, 0, 0) + q
    if an:
        out += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + _ip_b(answer_ip)
    return out


def arp(op, smac, sip, tmac, tip):
    body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, _mac_b(smac), _ip_b(sip), _mac_b(tmac), _ip_b(tip))
    return eth(smac, "ff:ff:ff:ff:ff:ff" if op == 1 else tmac, 0x0806, body)


class Cap:
    """Collects (ts, frame) and writes them sorted by time."""

    def __init__(self):
        self.frames = []

    def add(self, ts, frame):
        self.frames.append((round(ts, 6), frame))

    def ip(self, ts, src, dst, proto, l4, ttl=64):
        self.add(ts, eth(mac_of(src), mac_of(dst), 0x0800, ipv4(src, dst, proto, l4, ttl)))

    def write(self, path):
        with PcapWriter(path) as w:
            for ts, fr in sorted(self.frames, key=lambda x: x[0]):
                w.write(ts, fr)

    # ---- building blocks
    def tcp_session(self, t, c, s, sport, dport, rng, exchanges=3, req=300, resp=1200, rtt=0.02, close=True):
        """Complete TCP connection: handshake, request/response pairs, FIN from the client."""
        cs, ss = rng.randrange(1 << 32), rng.randrange(1 << 32)
        self.ip(t, c, s, 6, tcp(sport, dport, cs, 0, SYN))
        self.ip(t + rtt, s, c, 6, tcp(dport, sport, ss, cs + 1, SYN | ACK, 65160))
        self.ip(t + rtt * 1.1, c, s, 6, tcp(sport, dport, cs + 1, ss + 1, ACK, 502))
        t += rtt * 1.2
        for _ in range(exchanges):
            self.ip(t, c, s, 6, tcp(sport, dport, cs, ss, PSH | ACK, 502, b"q" * req))
            self.ip(t + rtt, s, c, 6, tcp(dport, sport, ss, cs, PSH | ACK, 509, b"r" * resp))
            self.ip(t + rtt * 1.1, c, s, 6, tcp(sport, dport, cs, ss, ACK, 502))
            t += rtt * 1.5 + rng.random() * 0.5
        if close:
            self.ip(t, c, s, 6, tcp(sport, dport, cs, ss, FIN | ACK, 502))
            self.ip(t + rtt, s, c, 6, tcp(dport, sport, ss, cs, FIN | ACK, 509))
            self.ip(t + rtt * 1.1, c, s, 6, tcp(sport, dport, cs, ss, ACK, 502))
        return t + rtt

    def dns(self, t, c, name, rng, rcode=0, server=GW):
        qid = rng.randrange(65536)
        sp = rng.randrange(20000, 60000)
        self.ip(t, c, server, 17, udp(sp, 53, dns_msg(qid, name)))
        self.ip(t + 0.008, server, c, 17, udp(53, sp, dns_msg(qid, name, True, rcode, rng.choice(PUBLIC))))


# ------------------------------------------------------------------------------------------------- scenarios
T0 = 1766400000.0       # 2025-12-22 10:40 UTC: fixed so the captures are byte-identical on every run


def benign_home(cap, rng, t0=T0, minutes=10):
    """A normal evening at home: two phones and a laptop browsing, a TV announcing itself (SSDP/mDNS), a smart plug
    checking in with jitter, NTP, one long SSH session to the NAS, a few lookups that fail (typos)."""
    phones = [LAN + "20", LAN + "21", LAN + "35"]
    end = t0 + minutes * 60
    t = t0
    while t < end:
        c = rng.choice(phones)
        name = rng.choice(NAMES)
        cap.dns(t, c, name, rng)
        s = rng.choice(PUBLIC)
        for _ in range(rng.randint(1, 3)):
            cap.tcp_session(t + 0.05, c, s, rng.randrange(40000, 60000), 443, rng, rng.randint(2, 8),
                            rng.randint(200, 900), rng.randint(500, 1460))
        t += rng.uniform(1.0, 6.0)
    for k in range(minutes * 2):                                       # TV: SSDP + mDNS every 30 s
        cap.ip(t0 + 30 * k, LAN + "50", "239.255.255.250", 17, udp(50000, 1900, b"M-SEARCH * HTTP/1.1\r\n"))
        cap.ip(t0 + 30 * k + 1, LAN + "50", "224.0.0.251", 17, udp(5353, 5353, b"\x00" * 40))
    t = t0
    while t < end:                                                     # smart plug, 60 s +- 15 s
        cap.tcp_session(t, LAN + "60", "52.95.120.40", rng.randrange(40000, 60000), 8883, rng, 1, 120, 80)
        t += 60 + rng.uniform(-15, 15)
    for k in range(minutes // 2):                                      # NTP
        cap.ip(t0 + 120 * k, LAN + "20", "162.159.200.1", 17, udp(123, 123, b"\x23" + b"\x00" * 47))
    cap.tcp_session(t0 + 5, LAN + "35", LAN + "10", 51515, 22, rng, 40, 80, 120)   # one SSH session to the NAS
    for name in ("wwww.google.com", "gooogle.con", "printer.home"):     # typos: NXDOMAIN but not random
        cap.dns(t0 + rng.uniform(0, minutes * 60), LAN + "21", name, rng, rcode=3)


def port_scan(cap, rng, t0=T0 + 100, attacker=LAN + "66", target=LAN + "10", ports=range(1, 301)):
    open_ports = {22, 80, 443, 445}
    for i, p in enumerate(ports):
        t = t0 + i * 0.02
        sp = 40000 + i
        cap.ip(t, attacker, target, 6, tcp(sp, p, 1000 + i, 0, SYN, 1024))
        if p in open_ports:
            cap.ip(t + 0.001, target, attacker, 6, tcp(p, sp, 5000, 1001 + i, SYN | ACK))
            cap.ip(t + 0.002, attacker, target, 6, tcp(sp, p, 1001 + i, 0, RST, 0))
        else:
            cap.ip(t + 0.001, target, attacker, 6, tcp(p, sp, 0, 1001 + i, RST | ACK, 0))


def host_sweep(cap, rng, t0=T0 + 200, attacker=LAN + "66"):
    for i in range(1, 255):
        dst = LAN + str(i)
        if dst == attacker:
            continue
        cap.ip(t0 + i * 0.05, attacker, dst, 1, icmp(8))
        if i in (1, 10, 20, 21, 35, 50, 60):
            cap.ip(t0 + i * 0.05 + 0.002, dst, attacker, 1, icmp(0))


def syn_flood(cap, rng, t0=T0 + 300, target=LAN + "10", n=1500):
    for i in range(n):
        src = f"{rng.randint(11, 220)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        sp = rng.randrange(1024, 65535)
        t = t0 + i * 0.005
        cap.ip(t, src, target, 6, tcp(sp, 80, rng.randrange(1 << 32), 0, SYN, 512))
        cap.ip(t + 0.0005, target, src, 6, tcp(80, sp, rng.randrange(1 << 32), 0, SYN | ACK))


def brute_force(cap, rng, t0=T0 + 400, attacker=LAN + "66", target=LAN + "10", n=40, port=22):
    t = t0
    for i in range(n):
        t = cap.tcp_session(t, attacker, target, 45000 + i, port, rng, 2, 60, 40, rtt=0.003) + 0.2


def dns_tunnel(cap, rng, t0=T0 + 500, client=LAN + "30", n=40):
    import base64
    for i in range(n):
        chunk = base64.b32encode(rng.randbytes(35)).decode().lower().rstrip("=")
        cap.dns(t0 + i * 0.8, client, f"{chunk[:50]}.{chunk[50:]}x{i}.t.exfil-cdn.net", rng)


def dga(cap, rng, t0=T0 + 520, client=LAN + "31", n=25):
    for i in range(n):
        name = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(rng.randint(12, 18))) + ".com"
        cap.dns(t0 + i * 1.5, client, name, rng, rcode=3)


def beacon(cap, rng, t0=T0 + 30, client=LAN + "40", server="45.61.136.12", port=4444, n=20, every=30.0):
    for i in range(n):
        cap.tcp_session(t0 + i * every + rng.uniform(-0.3, 0.3), client, server, 49000 + i, port, rng, 1, 64, 32)


def arp_spoof(cap, rng, t0=T0 + 50, attacker_mac="02:00:00:00:01:66"):
    for k in range(5):
        cap.add(t0 + k * 10, arp(2, GW_MAC, GW, mac_of(LAN + "20"), LAN + "20"))       # real gateway
        cap.add(t0 + k * 10 + 2, arp(2, attacker_mac, GW, mac_of(LAN + "20"), LAN + "20"))  # attacker claims it


def telnet_inbound(cap, rng, t0=T0 + 600, target=LAN + "70"):
    for i in range(10):
        src = f"103.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}"
        sp = rng.randrange(1024, 65535)
        cap.ip(t0 + i * 2, src, target, 6, tcp(sp, 23, 1, 0, SYN))
        cap.ip(t0 + i * 2 + 0.01, target, src, 6, tcp(23, sp, 2, 2, RST | ACK, 0))


def ftp_cleartext(cap, rng, t0=T0 + 610, client=LAN + "35", server=LAN + "10"):
    cs, ss = 100, 900
    cap.ip(t0, client, server, 6, tcp(50001, 21, cs, 0, SYN))
    cap.ip(t0 + 0.01, server, client, 6, tcp(21, 50001, ss, cs + 1, SYN | ACK))
    cap.ip(t0 + 0.02, client, server, 6, tcp(50001, 21, cs + 1, ss + 1, ACK))
    cap.ip(t0 + 0.1, server, client, 6, tcp(21, 50001, ss + 1, cs + 1, PSH | ACK, payload=b"220 NAS FTP\r\n"))
    cap.ip(t0 + 0.2, client, server, 6, tcp(50001, 21, cs + 1, ss + 14, PSH | ACK, payload=b"USER admin\r\n"))
    cap.ip(t0 + 0.3, client, server, 6, tcp(50001, 21, cs + 13, ss + 14, PSH | ACK, payload=b"PASS admin123\r\n"))


SCENARIOS = {
    # name: (builders, rule ids that MUST fire, rule ids that must NOT fire)
    "benign_home": ([benign_home], set(), None),
    "port_scan": ([benign_home, port_scan], {"net.port_scan"}, None),
    "host_sweep": ([benign_home, host_sweep], {"net.host_sweep"}, None),
    "syn_flood": ([benign_home, syn_flood], {"net.syn_flood"}, None),
    "brute_force": ([benign_home, brute_force], {"net.brute_force"}, None),
    "dns_tunnel": ([benign_home, dns_tunnel], {"net.dns_tunnel"}, None),
    "dga": ([benign_home, dga], {"net.dga"}, None),
    "beacon_backdoor": ([benign_home, beacon], {"net.beaconing", "net.backdoor_port"}, None),
    "arp_spoof": ([benign_home, arp_spoof], {"net.arp_spoof"}, None),
    "telnet_inbound": ([benign_home, telnet_inbound], {"net.inbound_telnet"}, None),
    "ftp_cleartext": ([benign_home, ftp_cleartext], {"net.cleartext_login"}, None),
}


SCENARIOS["demo"] = ([benign_home, port_scan, brute_force, dns_tunnel, arp_spoof],
                     {"net.port_scan", "net.brute_force", "net.dns_tunnel", "net.arp_spoof"}, None)


def build(name, seed=7, minutes=10):
    """minutes = length of the benign background (the phone's test and demo captures use 3 to stay small)."""
    rng = random.Random(f"{name}:{seed}")
    cap = Cap()
    for b in SCENARIOS[name][0]:
        b(cap, rng, minutes=minutes) if b is benign_home else b(cap, rng)
    return cap


def write_all(outdir, seed=7, minutes=10):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {}
    for name in SCENARIOS:
        p = out / f"{name}.pcap"
        build(name, seed, minutes).write(p)
        paths[name] = p
    return paths


if __name__ == "__main__":
    for n, p in write_all(sys.argv[1] if len(sys.argv) > 1 else "artifacts/network/captures").items():
        print(n, p, p.stat().st_size)
