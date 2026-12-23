"""Flow extractor: packets -> bidirectional flows with CICFlowMeter-style features.

The flow classifier is trained on CIC-IDS2017 (MachineLearningCSV), whose features were made by CICFlowMeter v3.
To keep train/serve skew small, this extractor follows CICFlowMeter's definitions, including its quirks:
  - a flow is the 5-tuple in both directions; "forward" is the direction of the flow's first packet
  - "packet length" is the transport PAYLOAD length (headers not counted)
  - times are microseconds; standard deviations are sample std (n-1), 0 for fewer than 2 values
  - a flow ends 120 s after its first packet (flow timeout) or at the first packet carrying FIN (CICFlowMeter v3
    closes the flow there; the peer's FIN/ACK then starts a new flow - documented CIC-IDS2017 artefact we copy)
  - Init_Win_bytes_* is the TCP window of the first packet in that direction, -1 if there is none
  - Down/Up Ratio is bwd packets // fwd packets (integer division)
Not identical (documented in docs/NETWORK.md): CICFlowMeter's exact float formatting, its bulk / subflow / active-idle
features (not used here) and its handling of out-of-order captures. Python and Kotlin (threat/net/Flows.kt) must give
the same features on the test captures (tests/test_network.py writes the goldens).

Each Flow also keeps what the behaviour rules need (SYN-only, answered, RST, DNS names, first/last time).
"""
import math
from dataclasses import dataclass, field

from core.network.packets import FIN, SYN, RST, PSH, ACK, URG

FLOW_TIMEOUT_S = 120.0

FEATURES = [
    "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd Packets/s", "Bwd Packets/s", "Min Packet Length", "Max Packet Length", "Packet Length Mean",
    "Packet Length Std", "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
    "URG Flag Count", "Down/Up Ratio", "Init_Win_bytes_forward", "Init_Win_bytes_backward", "act_data_pkt_fwd",
]


class _Stat:
    """Running count / sum / min / max / sample std (Welford), like Apache SummaryStatistics."""
    __slots__ = ("n", "s", "mn", "mx", "mean", "m2")

    def __init__(self):
        self.n, self.s, self.mn, self.mx, self.mean, self.m2 = 0, 0.0, 0.0, 0.0, 0.0, 0.0

    def add(self, x):
        self.n += 1
        self.s += x
        if self.n == 1:
            self.mn = self.mx = x
        else:
            self.mn, self.mx = min(self.mn, x), max(self.mx, x)
        d = x - self.mean
        self.mean += d / self.n
        self.m2 += d * (x - self.mean)

    def std(self):
        return math.sqrt(self.m2 / (self.n - 1)) if self.n > 1 else 0.0

    def avg(self):
        return self.s / self.n if self.n else 0.0


@dataclass
class Flow:
    src: str
    sport: int
    dst: str
    dport: int
    proto: int
    first: float
    last: float = 0.0
    fwd_n: int = 0
    bwd_n: int = 0
    fwd_len: _Stat = field(default_factory=_Stat)
    bwd_len: _Stat = field(default_factory=_Stat)
    all_len: _Stat = field(default_factory=_Stat)
    iat: _Stat = field(default_factory=_Stat)
    fwd_iat: _Stat = field(default_factory=_Stat)
    bwd_iat: _Stat = field(default_factory=_Stat)
    last_fwd: float = -1.0
    last_bwd: float = -1.0
    flags: dict = field(default_factory=lambda: {"FIN": 0, "SYN": 0, "RST": 0, "PSH": 0, "ACK": 0, "URG": 0})
    init_win_fwd: int = -1
    init_win_bwd: int = -1
    act_data_fwd: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    closed_by: str = ""                 # "fin" | "timeout" | "" (still open at the end of the capture)
    syn_only: bool = True               # TCP: every forward packet was a bare SYN and nothing came back
    rst_back: bool = False              # the responder answered with RST (closed port)
    attempt: bool = True                # UDP/ICMP, or TCP whose first packet is a bare SYN (a real connection
                                        # attempt; not a FIN/ACK left over after CICFlowMeter closed the flow)
    fwd_syn: bool = False               # the initiator sent a SYN ...
    fwd_ack: bool = False               # ... and ever acknowledged anything (a completed handshake)
    icmp_types: set = field(default_factory=set)
    dns: list = field(default_factory=list)     # (qname, is_response, rcode, qtype)
    cleartext: set = field(default_factory=set)

    @property
    def half_open(self):
        """TCP connection attempt the initiator never completed (SYN without any ACK from its side)."""
        return self.proto == 6 and self.fwd_syn and not self.fwd_ack

    @property
    def answered(self):
        return self.bwd_n > 0 and not self.rst_back

    def add(self, p, forward):
        t = p.ts
        if self.fwd_n + self.bwd_n > 0:
            self.iat.add((t - self.last) * 1e6)
        elif p.proto == 6:
            self.attempt = (p.flags & (SYN | ACK)) == SYN
        self.last = t
        n = p.payload
        self.all_len.add(n)
        if forward:
            if self.last_fwd >= 0:
                self.fwd_iat.add((t - self.last_fwd) * 1e6)
            self.last_fwd = t
            self.fwd_n += 1
            self.fwd_len.add(n)
            self.fwd_bytes += n
            if n >= 1:
                self.act_data_fwd += 1
            if p.proto == 6 and self.init_win_fwd < 0:
                self.init_win_fwd = p.win
            if p.proto == 6:
                self.fwd_syn |= bool(p.flags & SYN)
                self.fwd_ack |= bool(p.flags & ACK)
            if p.proto != 6 or (p.flags & (SYN | ACK | RST | FIN)) != SYN or n:
                self.syn_only = False
        else:
            if self.last_bwd >= 0:
                self.bwd_iat.add((t - self.last_bwd) * 1e6)
            self.last_bwd = t
            self.bwd_n += 1
            self.bwd_len.add(n)
            self.bwd_bytes += n
            if p.proto == 6 and self.init_win_bwd < 0:
                self.init_win_bwd = p.win
            self.syn_only = False
            if p.proto == 6 and p.flags & RST:
                self.rst_back = True
        if p.proto == 6:
            f = p.flags
            for name, bit in (("FIN", FIN), ("SYN", SYN), ("RST", RST), ("PSH", PSH), ("ACK", ACK), ("URG", URG)):
                if f & bit:
                    self.flags[name] += 1
        if p.icmp_type >= 0:
            self.icmp_types.add(p.icmp_type)
        if p.dns:
            self.dns.append(p.dns)
        if p.cleartext:
            self.cleartext.add(p.cleartext)

    def features(self):
        dur_us = (self.last - self.first) * 1e6
        dur_s = dur_us / 1e6
        tot = self.fwd_n + self.bwd_n
        rate = lambda x: (x / dur_s) if dur_s > 0 else 0.0
        fl, bl, al = self.fwd_len, self.bwd_len, self.all_len
        return [
            float(self.dport), dur_us, float(self.fwd_n), float(self.bwd_n),
            float(self.fwd_bytes), float(self.bwd_bytes),
            fl.mx, fl.mn, fl.avg(), fl.std(),
            bl.mx, bl.mn, bl.avg(), bl.std(),
            rate(self.fwd_bytes + self.bwd_bytes), rate(tot), self.iat.avg(), self.iat.std(), self.iat.mx, self.iat.mn,
            self.fwd_iat.s, self.fwd_iat.avg(), self.fwd_iat.std(), self.fwd_iat.mx, self.fwd_iat.mn,
            self.bwd_iat.s, self.bwd_iat.avg(), self.bwd_iat.std(), self.bwd_iat.mx, self.bwd_iat.mn,
            rate(self.fwd_n), rate(self.bwd_n), al.mn, al.mx, al.avg(), al.std(),
            float(self.flags["FIN"]), float(self.flags["SYN"]), float(self.flags["RST"]), float(self.flags["PSH"]),
            float(self.flags["ACK"]), float(self.flags["URG"]),
            float(self.bwd_n // self.fwd_n) if self.fwd_n else 0.0,
            float(self.init_win_fwd), float(self.init_win_bwd), float(self.act_data_fwd),
        ]

    def summary(self):
        return {"src": self.src, "sport": self.sport, "dst": self.dst, "dport": self.dport, "proto": self.proto,
                "first": round(self.first, 6), "last": round(self.last, 6), "fwd_pkts": self.fwd_n,
                "bwd_pkts": self.bwd_n, "fwd_bytes": self.fwd_bytes, "bwd_bytes": self.bwd_bytes}


class FlowTable:
    """Feed packets in time order; finished flows come out of add() and flush()."""

    def __init__(self, timeout=FLOW_TIMEOUT_S):
        self.timeout = timeout
        self.open = {}
        self.arp = []                   # ARP packets (rules look at IP -> MAC claims)
        self.n_packets = 0
        self.first_ts = None
        self.last_ts = None

    @staticmethod
    def _key(p):
        a, b = (p.src, p.sport), (p.dst, p.dport)
        return (p.proto,) + ((a + b) if a <= b else (b + a))

    def add(self, p):
        """Returns the list of flows this packet finished (0, 1 or 2)."""
        done = []
        if p.l3 == "arp":
            self.arp.append(p)
            self._clock(p.ts)
            return done
        if p.l3 not in ("ip4", "ip6"):
            return done
        self.n_packets += 1
        self._clock(p.ts)
        k = self._key(p)
        f = self.open.get(k)
        if f is not None and p.ts - f.first > self.timeout:
            f.closed_by = "timeout"
            done.append(self.open.pop(k))
            f = None
        if f is None:
            f = Flow(p.src, p.sport, p.dst, p.dport, p.proto, first=p.ts, last=p.ts)
            self.open[k] = f
        forward = (p.src, p.sport) == (f.src, f.sport) and p.dst == f.dst
        f.add(p, forward)
        if p.proto == 6 and p.flags & FIN:
            f.closed_by = "fin"
            done.append(self.open.pop(k))
        return done

    def _clock(self, ts):
        self.first_ts = ts if self.first_ts is None else min(self.first_ts, ts)
        self.last_ts = ts if self.last_ts is None else max(self.last_ts, ts)

    def expire(self, now):
        """Flows idle past the timeout (live capture calls this periodically)."""
        out = [f for f in self.open.values() if now - f.first > self.timeout]
        for f in out:
            f.closed_by = "timeout"
        self.open = {k: f for k, f in self.open.items() if not (now - f.first > self.timeout)}
        return out

    def flush(self):
        out = list(self.open.values())
        self.open = {}
        return out


def flows_from_packets(pkts, timeout=FLOW_TIMEOUT_S):
    """All flows of a capture, in order of first packet. Returns (flows, table) - table.arp holds ARP packets."""
    t = FlowTable(timeout)
    out = []
    for p in pkts:
        out += t.add(p)
    out += t.flush()
    out.sort(key=lambda f: (f.first, f.src, f.sport, f.dst, f.dport))
    return out, t
