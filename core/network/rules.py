"""Network behaviour rules (shared/network/net_rules.yaml) over flows and ARP packets.

signals(flows, arp, t0, t1) -> list of signal dicts, each about one ACTOR (the device that started the behaviour):
  {"id", "detector": "net_rules", "severity", "fact", "actor", "target", "count", "span": None, "url": None}
Deterministic: same flows -> same signals, in a fixed order (window start, rule order, actor). The Kotlin port
(threat/net/NetRules.kt) must give the same list on the test captures.
"""
import bisect
import ipaddress
import math
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "shared" / "network" / "net_rules.yaml"
FEED = ROOT / "shared" / "network" / "ip_blocklist.txt"
SERVICE = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP", 445: "Windows file sharing (SMB)",
           993: "IMAP", 995: "POP3", 1433: "SQL Server", 2323: "Telnet", 3306: "MySQL", 3389: "Remote Desktop",
           5432: "PostgreSQL", 5900: "VNC remote desktop", 8291: "MikroTik router admin"}
CLEARTEXT_HOW = {"telnet": "Telnet", "ftp_user": "FTP", "http_basic": "HTTP basic authentication"}


@lru_cache(maxsize=1)
def load(path=RULES):
    c = yaml.safe_load(open(path, encoding="utf-8"))
    c["by_id"] = {r["id"]: r for r in c["rules"]}
    return c


@lru_cache(maxsize=4)
def load_feed(path=None):
    """Offline IP blocklist: (set of IPs, feed name). Missing file = empty feed. path None = FEED."""
    ips, name = set(), "offline IP blocklist"
    p = Path(path or FEED)
    if not p.exists():
        return frozenset(), name
    for line in open(p, encoding="utf-8"):
        line = line.strip()
        if line.startswith("# name:"):
            name = line.split(":", 1)[1].strip()
        if line and not line.startswith("#"):
            ips.add(line.split()[0])
    return frozenset(ips), name


@lru_cache(maxsize=1)
def _nets():
    c = load()
    return ([ipaddress.ip_network(n) for n in c["lan_networks"]], [ipaddress.ip_network(n) for n in c["group_networks"]])


def _addr(ip):
    try:
        return ipaddress.ip_address(ip)
    except ValueError:
        return None


@lru_cache(maxsize=65536)
def is_private(ip):
    """LAN-side / non-internet address (net_rules.yaml lan_networks). Unparseable counts as LAN (never 'outside')."""
    a = _addr(ip)
    return a is None or any(a.version == n.version and a in n for n in _nets()[0])


@lru_cache(maxsize=65536)
def is_group(ip):
    """Multicast or broadcast destination: group_networks, or an IPv4 LAN address ending in .255."""
    a = _addr(ip)
    if a is None:
        return False
    if any(a.version == n.version and a in n for n in _nets()[1]):
        return True
    return a.version == 4 and (int(a) & 0xFF) == 0xFF and is_private(ip)


def entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def base_domain(name):
    """Last two labels (three for a 2-letter second-level under a ccTLD, e.g. example.co.in). Good enough to group
    lookups; not used for any allow decision."""
    parts = [p for p in name.split(".") if p]
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "net", "org", "gov", "ac", "edu"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _fmt(r, **kw):
    return r["fact"].format(**kw)


def _sig(r, sev, fact, actor, target, count):
    return {"id": r["id"], "detector": "net_rules", "severity": sev, "fact": fact, "actor": actor,
            "target": target, "count": count, "span": None, "url": None}


def windows(t0, t1, size, hop):
    """Start times of the sliding windows that cover [t0, t1]."""
    if t0 is None:
        return []
    out, s = [], t0
    while True:
        out.append(s)
        if s + size >= t1:
            return out
        s += hop


def _window_signals(fl, c, win):
    """Rules that count behaviour inside one window. fl = flows that started in it."""
    R = c["by_id"]
    ign = set(c["ignore_ports"])
    out = []
    # only real connection attempts count (see Flow.attempt); discovery / multicast traffic never counts
    usable = [f for f in fl if f.attempt and not is_group(f.dst) and f.dport not in ign]

    # port scan: one actor, one target, many distinct ports, mostly refused / unanswered
    r = R["net.port_scan"]
    by = defaultdict(list)
    for f in usable:
        if f.proto in (6, 17):
            by[(f.src, f.dst)].append(f)
    for (a, t), fs in sorted(by.items()):
        ports = {f.dport for f in fs}
        fail = sum(1 for f in fs if not f.answered) / len(fs)
        if len(ports) >= r["min_ports"] and fail >= r["min_fail_ratio"]:
            sev = "critical" if len(ports) >= r["severity_critical_at"] else r["severity"]
            out.append(_sig(r, sev, _fmt(r, actor=a, n=len(ports), target=t, window=win), a, t, len(ports)))

    # host sweep: one actor, one port (or ICMP echo), many targets, mostly unanswered
    r = R["net.host_sweep"]
    by = defaultdict(list)
    for f in usable:
        key = "ping" if f.proto in (1, 58) and (8 in f.icmp_types or 128 in f.icmp_types) else f.dport
        if f.proto in (6, 17) or key == "ping":
            by[(f.src, key)].append(f)
    for (a, port), fs in sorted(by.items(), key=lambda kv: (kv[0][0], str(kv[0][1]))):
        hosts = {f.dst for f in fs}
        fail = sum(1 for f in fs if not f.answered) / len(fs)
        if len(hosts) >= r["min_hosts"] and fail >= r["min_fail_ratio"]:
            how = "with ping" if port == "ping" else f"on port {port}"
            out.append(_sig(r, r["severity"], _fmt(r, actor=a, n=len(hosts), how=how, window=win), a, how,
                            len(hosts)))

    # SYN flood: many half-open attempts at one service
    r = R["net.syn_flood"]
    by = defaultdict(list)
    for f in usable:
        if f.half_open:
            by[(f.dst, f.dport)].append(f)
    for (t, port), fs in sorted(by.items()):
        if len(fs) >= r["min_half_open"]:
            srcs = Counter(f.src for f in fs)
            top, top_n = srcs.most_common(1)[0]
            single = top_n >= 0.8 * len(fs)
            actor = top if single else t
            frm = f" from {top}" if single else f" from {len(srcs)} different addresses"
            out.append(_sig(r, r["severity"], _fmt(r, target=t, port=port, n=len(fs), window=win, from_text=frm),
                            actor, t, len(fs)))

    # brute force: many connections from one actor to one login service
    r = R["net.brute_force"]
    auth = set(c["auth_ports"])
    by = defaultdict(list)
    for f in usable:
        if f.proto == 6 and f.dport in auth:
            by[(f.src, f.dst, f.dport)].append(f)
    for (a, t, port), fs in sorted(by.items()):
        if len(fs) >= r["min_attempts"]:
            sev = "critical" if len(fs) >= r["severity_critical_at"] else r["severity"]
            out.append(_sig(r, sev, _fmt(r, actor=a, n=len(fs), service=SERVICE.get(port, f"port {port}"),
                                         target=t, window=win), a, t, len(fs)))

    # DNS tunnelling and DGA (queries are attributed to the device that asked)
    rt, rg = R["net.dns_tunnel"], R["net.dga"]
    long_q, subs, nx = defaultdict(set), defaultdict(set), defaultdict(set)
    for f in fl:
        for name, is_resp, rcode, _ in f.dns:
            if not name or name.endswith(".local") or name.endswith(".arpa"):
                continue
            labels = name.split(".")
            base = base_domain(name)
            sub = name[:-len(base)].rstrip(".") if name.endswith(base) else ""
            if not is_resp:
                longest = max((len(x) for x in labels), default=0)
                rnd = any(len(x) >= rt["random_label_len"] and entropy(x) >= rt["random_label_entropy"]
                          for x in labels[:-2])
                if longest >= rt["long_label"] or len(name) >= rt["long_name"] or rnd:
                    long_q[(f.src, base)].add(name)
                if sub:
                    subs[(f.src, base)].add(sub)
            elif rcode == 3:
                lab = labels[-2] if len(labels) >= 2 else labels[0]
                if len(lab) >= rg["min_label_len"] and entropy(lab) >= rg["min_entropy"]:
                    nx[f.src].add(name)
    flagged = set()
    for (a, base), names in sorted(long_q.items()):
        if len(names) >= rt["min_long_queries"]:
            flagged.add((a, base))
            out.append(_sig(rt, rt["severity"], _fmt(rt, actor=a, n=len(names), domain=base), a, base, len(names)))
    for (a, base), ss in sorted(subs.items()):
        if (a, base) not in flagged and len(ss) >= rt["min_unique_subdomains"]:
            out.append(_sig(rt, rt["severity"], _fmt(rt, actor=a, n=len(ss), domain=base), a, base, len(ss)))
    for a, names in sorted(nx.items()):
        if len(names) >= rg["min_nxdomain"]:
            out.append(_sig(rg, rg["severity"], _fmt(rg, actor=a, n=len(names)), a, "", len(names)))

    # inbound Telnet from the internet to a LAN device (Mirai-style): grouped by the LAN device, since botnet probes
    # come from many different outside addresses. The actor is the exposed device (it is what needs fixing).
    r = R["net.inbound_telnet"]
    by = defaultdict(list)
    for f in usable:
        if f.proto == 6 and f.dport in (23, 2323) and not is_private(f.src) and is_private(f.dst):
            by[f.dst].append(f)
    for t, fs in sorted(by.items()):
        if len(fs) >= r["min_attempts"]:
            srcs = sorted({f.src for f in fs})
            who = srcs[0] if len(srcs) == 1 else f"{len(srcs)} outside addresses"
            out.append(_sig(r, r["severity"], _fmt(r, actor=who, target=t, n=len(fs)), t, t, len(fs)))
    return out


def _capture_signals(flows, arp, c, feed_path=None):
    """Rules that look at the whole capture (or the Sentinel's rolling history)."""
    R = c["by_id"]
    out = []

    # beaconing: same actor -> outside server:port at a steady interval
    r = R["net.beaconing"]
    web = set(c["web_ports"])
    by = defaultdict(list)
    for f in flows:
        if f.attempt and f.proto in (6, 17) and not is_private(f.dst) and f.dport not in (53, 123, 5353) \
                and f.dport not in c["ignore_ports"]:
            by[(f.src, f.dst, f.dport)].append(f.first)
    for (a, t, port), ts in sorted(by.items()):
        ts = sorted(ts)
        if len(ts) < r["min_connections"] or ts[-1] - ts[0] < r["min_span_s"]:
            continue
        gaps = [b - x for x, b in zip(ts, ts[1:])]
        mean = sum(gaps) / len(gaps)
        if mean < r["min_interval_s"]:
            continue
        sd = math.sqrt(sum((g - mean) ** 2 for g in gaps) / (len(gaps) - 1)) if len(gaps) > 1 else 0.0
        if sd / mean <= r["max_cv"]:
            sev = "medium" if (r.get("severity_medium_if_not_web") and port not in web) else r["severity"]
            out.append(_sig(r, sev, _fmt(r, actor=a, target=t, port=port, interval=int(round(mean)), n=len(ts)),
                            a, t, len(ts)))

    # ARP spoofing: one IP claimed by more than one MAC (replies and gratuitous announcements)
    r = R["net.arp_spoof"]
    claims = defaultdict(set)
    for p in arp:
        if p.src and p.src != "0.0.0.0" and p.src_mac and (p.arp_op == 2 or p.src == p.dst):
            claims[p.src].add(p.src_mac)
    for ip, macs in sorted(claims.items()):
        if len(macs) >= 2:
            m = sorted(macs)
            out.append(_sig(r, r["severity"], _fmt(r, ip=ip, n=len(m), macs=", ".join(m)), ip, ip, len(m)))

    # backdoor / botnet ports with data both ways
    r = R["net.backdoor_port"]
    seen = set()
    for f in flows:
        if f.proto == 6 and f.dport in c["backdoor_ports"] and f.fwd_bytes > 0 and f.bwd_bytes > 0:
            k = (f.src, f.dst, f.dport)
            if k not in seen:
                seen.add(k)
                out.append(_sig(r, r["severity"], _fmt(r, actor=f.src, target=f.dst, port=f.dport), f.src, f.dst, 1))

    # logins in clear text
    r = R["net.cleartext_login"]
    seen = set()
    for f in flows:
        for how in sorted(f.cleartext):
            k = (f.src, f.dst, how)
            if k not in seen:
                seen.add(k)
                out.append(_sig(r, r["severity"], _fmt(r, actor=f.src, target=f.dst, how=CLEARTEXT_HOW[how]),
                                f.src, f.dst, 1))

    # offline IP blocklist
    r = R["net.feed_ip"]
    feed, name = load_feed(feed_path)
    if feed:
        seen = set()
        for f in flows:
            for ip, actor in ((f.dst, f.src), (f.src, f.dst)):
                if ip in feed and (actor, ip) not in seen:
                    seen.add((actor, ip))
                    out.append(_sig(r, r["severity"], _fmt(r, actor=actor, ip=ip, feed=name), actor, ip, 1))
    return out


def signals(flows, arp=(), t0=None, t1=None, cfg=None, feed_path=None):
    """All rule signals for a capture. Window rules are deduplicated per (rule, actor, target): the window with the
    largest count is kept, so a 5-minute scan is one signal, not ten."""
    c = cfg or load()
    if flows:
        t0 = min(f.first for f in flows) if t0 is None else t0
        t1 = max(f.last for f in flows) if t1 is None else t1
    best = {}
    order = []
    fl_sorted = sorted(flows, key=lambda f: f.first)
    firsts = [f.first for f in fl_sorted]
    for ws in windows(t0, t1, c["window_s"], c["hop_s"]):
        fl = fl_sorted[bisect.bisect_left(firsts, ws):bisect.bisect_left(firsts, ws + c["window_s"])]
        if not fl:
            continue
        for s in _window_signals(fl, c, c["window_s"]):
            k = (s["id"], s["actor"], s["target"])
            if k not in best:
                order.append(k)
                best[k] = s
            elif s["count"] > best[k]["count"]:
                best[k] = s
    return [best[k] for k in order] + _capture_signals(flows, arp, c, feed_path)
