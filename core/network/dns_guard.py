"""DNS Guard: the reference detector for the phone's own DNS lookups (the app's threat/dns/DnsGuard.kt must match it).

One event = one DNS lookup seen by Expose's DNS-only VPN:
    {"t_ms": int, "uid": int | None, "app": str, "qname": str, "qtype": "A", "rcode": "NOERROR",
     "answers": ["1.2.3.4", ...], "resolver": "192.168.1.1", "network": "<opaque id>", "network_open": bool | None}
Only domain names (and, for the hijack check, the answer addresses) are used; no traffic content is ever seen.

Detectors (shared/network/dns_guard.yaml):
  dns.known_bad        the name is on the offline phishing filter (feed.bloom, Phishing.Database)        critical
  ml.dga               the registrable domain looks machine-generated (dga_v1 char-CNN)                   band
  dns.brand_lookalike  the name imitates a known brand (core/url/brands.py, the link checker's matcher)    medium
  dns.beaconing        one app looks up one domain on a near-regular schedule for 30+ minutes            medium
  dns.hijack           a well-known name answered with a private / reserved address                       medium
  dns.resolver_changed the network's DNS server changed after being stable                                 medium
  dns.open_wifi        the phone is on a Wi-Fi network without a password                                  medium
  dns.new_for_app      context: the first lookup of this domain by this app                                low
Policy (shared/policy/policy.yaml, dns_policy): known-bad -> HIGH_RISK; DGA high and (beaconing or new for the app)
-> HIGH_RISK; brand, hijack, open Wi-Fi or a DGA high -> SUSPICIOUS (a DGA flag only together with another sign; a timer
or a DNS server change never alone); a detector error with nothing else -> INCONCLUSIVE;
else SAFE_UNVERIFIED, which is never shown to the user.
"""
import hashlib
import hmac
import ipaddress
import json
import statistics
import time
import uuid
from functools import lru_cache
from pathlib import Path

import yaml

from core import explain_v2
from core.url import normalize, lists, brands
from core.url.bloom import Bloom, lookup as bloom_lookup

ROOT = Path(__file__).resolve().parents[2]
CFG = ROOT / "shared" / "network" / "dns_guard.yaml"
POLICY = ROOT / "shared" / "policy" / "policy.yaml"
NET_RULES = ROOT / "shared" / "network" / "net_rules.yaml"
FEED = ROOT / "artifacts" / "android" / "feed.bloom"
SCHEMA_VERSION = "2.1.0"
TEST_HMAC_KEY = b"yuga-test-key-not-secret"
MEDIUM = ("dns.brand_lookalike", "dns.beaconing", "dns.hijack", "dns.resolver_changed", "dns.open_wifi")
WEAK = frozenset(("dns.beaconing", "dns.resolver_changed"))


@lru_cache(maxsize=1)
def config():
    return yaml.safe_load(open(CFG, encoding="utf-8"))


@lru_cache(maxsize=1)
def policy_table():
    return yaml.safe_load(open(POLICY, encoding="utf-8"))["dns_policy"]


@lru_cache(maxsize=1)
def lan_networks():
    r = yaml.safe_load(open(NET_RULES, encoding="utf-8"))
    return [ipaddress.ip_network(n) for n in r["lan_networks"]]


def is_reserved(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in lan_networks())


def load_dga_scorer():
    """eTLD+1 -> calibrated probability, from ml/models/dga_v1 (PyTorch). None if the weights are not here (CI)."""
    try:
        import torch
        from ml.dga_model.train import load_model, OUT
        from ml.common.charcnn import encode
    except Exception:
        return None, None
    if not (OUT / "model.pt").exists():
        return None, None
    model, spec = load_model()
    cal = json.load(open(OUT / "calibration.json"))

    def score(domain):
        with torch.no_grad():
            z = float(model(torch.tensor([encode(domain, spec)]))[0])
        return 1.0 / (1.0 + pow(2.718281828459045, -z / cal["temperature"]))
    return score, cal


class DnsGuard:
    """Keeps per-app state (domains seen, lookup times) between events. Not thread-safe: one guard per VPN."""

    def __init__(self, feed_path=FEED, dga=None, dga_cal=None, hmac_key=TEST_HMAC_KEY, test_domains=()):
        self.cfg = config()
        self.feed = Bloom.load(feed_path) if feed_path and Path(feed_path).exists() else None
        if dga is None and dga_cal is None:
            dga, dga_cal = load_dga_scorer()
        self.dga, self.dga_cal = dga, dga_cal
        self.key = hmac_key
        self.test_domains = {d.lower() for d in test_domains}      # debug builds only: a safe live test
        self.seen = {}            # app -> set(etld1)
        self.times = {}           # (app, etld1) -> [t_ms]
        self.beacon_last = {}     # (app, etld1) -> t_ms of the last beaconing signal
        self.resolvers = {}       # network -> (resolver, n_events)
        self.resolver_alerted = set()
        self.wifi_last = {}       # network -> t_ms
        hb = self.cfg["heartbeat_domains"]
        self.heartbeat = {d.lower() for d in hb}

    # ------------------------------------------------------------------ helpers
    def _ignored(self, q, qtype):
        if qtype in self.cfg["ignore_qtypes"]:
            return True
        if "." not in q.strip("."):
            return True
        return any(q.endswith(s) for s in self.cfg["ignore_suffixes"])

    def _is_heartbeat(self, q, etld1):
        """On the reviewed list: the name itself or any parent of it. Parent matching matters for PSL private
        suffixes such as googleapis.com, where every subdomain is its own registrable domain."""
        return etld1 in self.heartbeat or any(q == d or q.endswith("." + d) for d in self.heartbeat)

    def _beacon(self, app, etld1, t):
        c = self.cfg["beaconing"]
        ts = self.times.setdefault((app, etld1), [])
        ts.append(t)
        del ts[:-c["history"]]
        if len(ts) < c["min_lookups"] or (ts[-1] - ts[0]) / 1000 < c["min_span_s"]:
            return None
        gaps = [(b - a) / 1000 for a, b in zip(ts, ts[1:])]
        med = statistics.median(gaps)
        mean = statistics.fmean(gaps)
        cv = statistics.pstdev(gaps) / mean if mean > 0 else 99.0
        if med < c["min_interval_s"] or cv > c["max_cv"]:
            return None
        last = self.beacon_last.get((app, etld1))
        if last is not None and (t - last) / 1000 < c["repeat_after_s"]:
            return None
        self.beacon_last[(app, etld1)] = t
        return {"n": len(ts), "every_s": round(med), "span_min": round((ts[-1] - ts[0]) / 60000)}

    # ------------------------------------------------------------------ one event
    def process(self, e, event_id=None, fail=frozenset()):
        t0 = time.perf_counter()
        q = str(e.get("qname", "")).strip().lower().rstrip(".")
        qtype = e.get("qtype", "A")
        app = e.get("app") or "unknown app"
        t = int(e["t_ms"])
        info = normalize.parse(f"http://{q}/") if q else None
        etld1 = info.etld1 if info is not None and info.valid and not info.is_ip else ""
        signals, detectors = [], []

        def run(det, fn):
            s = time.perf_counter()
            try:
                if det in fail:
                    raise RuntimeError("forced failure (test)")
                out = fn()
                detectors.append({"id": det, "status": "ok", "latency_ms": round((time.perf_counter() - s) * 1000, 3)})
                return out
            except Exception as ex:                     # a broken detector never stops the others
                detectors.append({"id": det, "status": "error", "latency_ms": round((time.perf_counter() - s) * 1000, 3),
                                  "error": type(ex).__name__})
                return None

        test_hit = q in self.test_domains
        skipped = not etld1 or (self._ignored(q, qtype) and not test_hit)
        if not skipped:
            allowlisted = lists.is_allowlisted(info)
            heartbeat = self._is_heartbeat(q, etld1)

            def known_bad():
                if test_hit:
                    return "test"
                if self.feed is None:
                    raise RuntimeError("no feed")
                return bloom_lookup(self.feed, info)
            hit = run("feed", known_bad)
            if hit:
                signals.append({"id": "dns.known_bad", "detector": "feed", "severity": "critical",
                                "fact": (f"{app} looked up {q}, a test name on Expose's debug blocklist" if hit == "test"
                                         else f"{app} looked up {q}, which is on a list of known phishing sites")})

            def dga():
                lab = info.label or ""
                if allowlisted or heartbeat or len(lab) < self.cfg["dga"]["min_label_chars"]:
                    return None
                if self.dga is None:
                    raise RuntimeError("no DGA model")
                return self.dga(etld1)
            p = run("dga_model", dga)
            if p is not None:
                th = self.dga_cal["thresholds"]
                band = "high" if p >= th["high"] else ("flag" if p >= th["flag"] else None)
                if band:
                    signals.append({"id": "ml.dga", "detector": "dga_model", "calibrated_score": round(p, 4),
                                    "calibration_ece": self.dga_cal.get("ece"), "band": band,
                                    "fact": f"{app} looked up {etld1}, a name that looks machine-generated "
                                            f"(like the random domains malware uses)"})

            found = run("brands", lambda: brands.match(info))      # no list here may hide a fake brand
            for f in (found or [])[:1]:
                bait = any(w in q for w in self.cfg["brand_bait_words"])
                # written with swapped characters (amaz0n): the brand's own spelling is nowhere in the name
                bait = bait or (f is not None and not any(tok[3] in q for br in brands.load_brands()
                                                          if br.brand_id == f["brand_id"] for tok in br.tokens))
                if f["check"] in ("brand_lookalike_domain", "brand_in_subdomain") and (f["how"] == "typo" or bait):
                    signals.append({"id": "dns.brand_lookalike", "detector": "brands", "severity": "medium",
                                    "fact": f"{app} looked up {q}, which imitates {f['brand']} but is not its official site"})

            b = run("beacon", lambda: None if (allowlisted or heartbeat) else self._beacon(app, etld1, t))
            if b:
                signals.append({"id": "dns.beaconing", "detector": "beacon", "severity": "medium",
                                "fact": f"{app} looked up {etld1} {b['n']} times, about every {b['every_s']} seconds "
                                        f"for {b['span_min']} minutes, like a program checking in with a server"})

            def hijack():
                if not allowlisted or q in self.cfg["hijack"]["expected_local_names"] or e.get("rcode", "NOERROR") != "NOERROR":
                    return None
                bad = [a for a in e.get("answers", []) if is_reserved(a)]
                return bad[0] if bad else None
            h = run("hijack", hijack)
            if h:
                signals.append({"id": "dns.hijack", "detector": "hijack", "severity": "medium",
                                "fact": f"the network's DNS answered {q} with the local address {h}; "
                                        f"someone on this network may be redirecting websites"})

            new = etld1 not in self.seen.setdefault(app, set())
            self.seen[app].add(etld1)
            if new and signals:
                signals.append({"id": "dns.new_for_app", "detector": "history", "severity": "low",
                                "fact": f"this is the first time {app} looked up {etld1}"})

        def resolver():
            net, res = e.get("network"), e.get("resolver")
            if not net or not res:
                return None
            prev = self.resolvers.get(net)
            if prev is None or prev[0] == res:
                self.resolvers[net] = (res, (prev[1] if prev else 0) + 1)
                return None
            self.resolvers[net] = (res, 1)
            if prev[1] >= self.cfg["resolver_change"]["min_events_before"] and (net, res) not in self.resolver_alerted:
                self.resolver_alerted.add((net, res))
                return prev[0], res
            return None
        rc = run("resolver", resolver)
        if rc:
            signals.append({"id": "dns.resolver_changed", "detector": "resolver", "severity": "medium",
                            "fact": f"this network's DNS server changed from {rc[0]} to {rc[1]}"})

        def wifi():
            net = e.get("network")
            if not e.get("network_open") or not net:
                return False
            last = self.wifi_last.get(net)
            if last is not None and (t - last) / 1000 < self.cfg["open_wifi"]["repeat_after_s"]:
                return False
            self.wifi_last[net] = t
            return True
        if run("wifi", wifi):
            signals.append({"id": "dns.open_wifi", "detector": "wifi", "severity": "medium",
                            "fact": "the phone is on a Wi-Fi network without a password; others on it may see or "
                                    "change unencrypted traffic"})

        pol = decide(signals, detectors)
        ev = {"schema_version": SCHEMA_VERSION, "event_id": event_id or str(uuid.uuid4()), "created_at_ms": t,
              "source": {"type": "network_dns"}, "threat_class": "phone_dns",
              "input_hmac_sha256": hmac.new(self.key, q.encode("utf-8"), hashlib.sha256).hexdigest(),
              "input_type": "dns_event", "entities": {},
              "network": {"app": app, "uid": e.get("uid"), "qname": q, "domain": etld1, "qtype": qtype,
                          "skipped": skipped},
              "signals": signals, "detectors": detectors, "policy": pol,
              "latency_ms": {"total": round((time.perf_counter() - t0) * 1000, 3)},
              "bundle_versions": {"schema": SCHEMA_VERSION, "policy": pol["policy_version"],
                                  "dns_guard": self.cfg["version"]}}
        ev["explanation"] = {"status": "template", "text": explain_v2.template(ev)}
        ev["show"] = pol["verdict"] in ("HIGH_RISK", "SUSPICIOUS")
        return ev


def decide(signals, detectors):
    """dns_policy rows, first match wins."""
    P = policy_table()
    ids = {s["id"] for s in signals}
    dga = next((s for s in signals if s["id"] == "ml.dga"), None)
    errors = [d["id"] for d in detectors if d["status"] != "ok"]
    rows = {r["id"]: r for r in P["rows"]}

    def out(rid, counted):
        r = rows[rid]
        return {"verdict": r["verdict"], "rule_row": r["row"], "rule_id": f"dns.{rid}", "reason": r["reason"],
                "policy_version": P["version"], "counted": counted,
                "ml_bands": {"dga": dga["band"]} if dga else {}}
    if "dns.known_bad" in ids:
        return out("known_bad", ["dns.known_bad"])
    if dga and dga["band"] == "high" and ({"dns.beaconing", "dns.new_for_app"} & ids):
        return out("dga_high_new_or_beacon", ["ml.dga"] + sorted({"dns.beaconing", "dns.new_for_app"} & ids))
    # a DGA "flag" (1% benign FPR) alone is kept in the evidence but not shown: at a few hundred unknown domains a
    # day it would mean several false alarms a day. "high" (0.1% FPR) counts on its own; "flag" only with another sign.
    # A timer or a changed DNS server happens on healthy phones: it never alerts alone, only as the second sign.
    strong = {i for i in ids if i in MEDIUM and i not in WEAK}
    model = dga and (dga["band"] == "high" or strong or "dns.beaconing" in ids)
    if strong or model:
        return out("one_medium", sorted(strong | (ids & WEAK)) + (["ml.dga"] if model else []))
    if errors:
        return out("detector_error", errors)
    return out("nothing_found", [])
