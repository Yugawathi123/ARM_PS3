"""Expose network engine: capture -> flows -> behaviour rules + flow classifier -> policy per device -> explanation.

    from core.network.engine import NetEngine
    report = NetEngine().analyze_pcap("capture.pcap")          # or analyze_packets(iterable of Pkt)

Same principles as the message engine (docs/ARCHITECTURE.md): rules and calibrated detectors decide, the policy
(core/policy_v2.py, shared/policy/policy.yaml) is the only place a verdict is made, every detector runs in a guard
(a failure means "no evidence" plus an INCONCLUSIVE floor, never risk), and Llama may only explain.

Report (schema_version net-1.0.0; the Kotlin port threat/net/NetEngine.kt builds the same fields):
  capture      packets, flows, devices, start/end, duration
  alerts[]     one per device (actor) with at least one signal: signals, policy, template explanation; worst first
  policy       the overall verdict = the worst alert's (SAFE_UNVERIFIED if none; INCONCLUSIVE if a detector failed
               and nothing was found)
  explanation  template for the overall verdict
Each alert is a self-contained evidence object (threat_class "network") that explain_v2 and the Llama runner accept.
"""
import hashlib
import time
import uuid
from collections import Counter, defaultdict
from pathlib import Path

from core import explain_v2, policy_v2
from core.network import rules as net_rules
from core.network.flows import flows_from_packets, FLOW_TIMEOUT_S
from core.network.model import default_model, WEIGHTS
from core.network.packets import read_pcap, PcapError

SCHEMA = "net-1.0.0"
ROOT = Path(__file__).resolve().parents[2]
VERDICT_RANK = {"HIGH_RISK": 0, "SUSPICIOUS": 1, "INCONCLUSIVE": 2, "SAFE_UNVERIFIED": 3, "UNSUPPORTED_INPUT": 4}
CLASS_TEXT = {"dos": "a denial-of-service attack", "ddos": "a distributed denial-of-service attack",
              "portscan": "a port scan", "bruteforce": "password guessing (brute force)",
              "webattack": "a web attack (SQL injection, XSS or login guessing)", "bot": "botnet traffic",
              "infiltration": "an infiltration (attacker inside the network)"}


def _sha(p):
    p = Path(p)
    return hashlib.sha256(p.read_bytes()).hexdigest()[:16] if p.exists() else None


class NetEngine:
    def __init__(self, model="default"):
        self.cfg = net_rules.load()
        self.model = default_model() if model == "default" else model
        pol, _ = policy_v2.load_policy()
        self.versions = {"schema": SCHEMA, "policy": pol["version"], "net_rules": _sha(net_rules.RULES),
                         "flow_model": _sha(WEIGHTS), "ip_feed": _sha(net_rules.FEED),
                         "prompt": explain_v2.PROMPT_VERSION + "/" + (_sha(explain_v2.SYSTEM_NET) or "")}

    # ------------------------------------------------------------------ entry points
    def analyze_pcap(self, path_or_bytes, source="pcap_file"):
        t0 = time.perf_counter()
        try:
            pkts = list(read_pcap(path_or_bytes))
        except (PcapError, OSError) as e:
            return self._unsupported(source, str(e), t0)
        return self.analyze_packets(pkts, source=source, _t0=t0)

    def analyze_packets(self, pkts, source="pi_capture", fail=frozenset(), _t0=None):
        t0 = _t0 or time.perf_counter()
        detectors, failed = [], []
        flows, table = self._run("flow_extraction", lambda: flows_from_packets(pkts), fail, detectors) or ([], None)
        if table is None:
            failed.append("flow_extraction")
        arp = table.arp if table else []
        n_pk = table.n_packets if table else 0
        if not flows and not arp:
            if failed:
                return self._unsupported(source, "flow extraction failed", t0)
            return self._unsupported(source, "no IPv4/IPv6/ARP packets in the capture", t0)
        return self.analyze_flows(flows, arp, n_pk, source, fail, detectors, failed, t0)

    def analyze_flows(self, flows, arp=(), n_packets=0, source="pi_capture", fail=frozenset(), detectors=None,
                      failed=None, t0=None):
        t0 = t0 or time.perf_counter()
        detectors = [] if detectors is None else detectors
        failed = [] if failed is None else failed
        sigs = self._run("net_rules", lambda: net_rules.signals(flows, arp, cfg=self.cfg), fail, detectors)
        if sigs is None:
            failed.append("net_rules")
            sigs = []
        ml = self._run("flow_model", lambda: self._ml(flows), fail, detectors)
        if ml is None:
            failed.append("flow_model")
            ml = []

        by_actor = defaultdict(list)
        for s in sigs + ml:
            by_actor[s["actor"]].append(s)
        alerts = []
        for actor, ss in by_actor.items():
            pol = policy_v2.decide({"input_ok": True, "signals": ss, "failed": failed})
            if pol["verdict"] == "SAFE_UNVERIFIED" and not any(s.get("severity") == "low" for s in ss):
                continue
            ev = {"threat_class": "network", "actor": actor, "signals": ss, "policy": pol}
            ev["explanation"] = {"status": "template", "text": explain_v2.template(ev)}
            alerts.append(ev)
        alerts.sort(key=lambda a: (VERDICT_RANK[a["policy"]["verdict"]], a["actor"]))

        risky = [a for a in alerts if a["policy"]["verdict"] in ("HIGH_RISK", "SUSPICIOUS")]
        if risky:
            overall = dict(risky[0]["policy"])
        else:
            overall = policy_v2.decide({"input_ok": True, "signals": [], "failed": failed})
        top = {"threat_class": "network", "policy": overall,
               "signals": [s for a in risky[:1] for s in a["signals"]]}
        devices = {f.src for f in flows} | {f.dst for f in flows}
        start = min((f.first for f in flows), default=None)
        end = max((f.last for f in flows), default=None)
        return {"schema_version": SCHEMA, "event_id": str(uuid.uuid4()), "created_at_ms": int(time.time() * 1000),
                "source": {"type": source}, "threat_class": "network", "bundle_versions": self.versions,
                "capture": {"packets": n_packets, "flows": len(flows), "arp_packets": len(arp),
                            "devices": len(devices), "start": start, "end": end,
                            "duration_s": round(end - start, 3) if start is not None else 0.0},
                "detectors": detectors, "alerts": alerts, "policy": overall,
                "explanation": {"status": "template", "text": explain_v2.template(top)},
                "latency_ms": {"total": round((time.perf_counter() - t0) * 1e3, 2)}}

    # ------------------------------------------------------------------ helpers
    def _ml(self, flows):
        """ml.flow signal per initiating device with enough flagged connections (net_rules.yaml `ml`)."""
        if self.model is None:
            raise RuntimeError("flow model weights not found (ml/models/flow_v1/weights.json)")
        if not flows:
            return []
        import numpy as np
        X = np.array([f.features() for f in flows], dtype=np.float32)
        score, fam, band = self.model.score(X)
        c = self.cfg["ml"]
        per = defaultdict(lambda: {"high": 0, "flag": 0, "max": 0.0, "fam": Counter()})
        for f, s, fa, b in zip(flows, score, fam, band):
            if b == "none" or not f.attempt:
                continue
            d = per[f.src]
            d[b] += 1
            d["max"] = max(d["max"], float(s))
            d["fam"][fa] += 1
        out = []
        for actor in sorted(per):
            d = per[actor]
            n = d["high"] + d["flag"]
            b = "high" if d["high"] >= c["min_high_flows"] else "flag" if n >= c["min_flag_flows"] else None
            if not b:
                continue
            fam_top = d["fam"].most_common(1)[0][0]
            out.append({"id": "ml.flow", "detector": self.model.name, "model_version": self.model.version,
                        "calibrated_score": round(d["max"], 4), "calibration_ece": None, "band": b,
                        "fact": c["fact"].format(n=n, actor=actor, family=CLASS_TEXT.get(fam_top, fam_top)),
                        "actor": actor, "target": "", "count": n, "family": fam_top, "span": None, "url": None})
        return out

    @staticmethod
    def _run(name, fn, fail, detectors):
        t0 = time.perf_counter()
        try:
            if name in fail:
                raise RuntimeError("injected failure (test)")
            out = fn()
            detectors.append({"id": name, "status": "ok", "latency_ms": round((time.perf_counter() - t0) * 1e3, 2)})
            return out
        except Exception as e:      # missing evidence + INCONCLUSIVE floor, never risk
            detectors.append({"id": name, "status": "error", "error": f"{type(e).__name__}: {e}"[:200],
                              "latency_ms": round((time.perf_counter() - t0) * 1e3, 2)})
            return None

    def _unsupported(self, source, why, t0):
        pol = policy_v2.decide({"input_ok": False})
        return {"schema_version": SCHEMA, "event_id": str(uuid.uuid4()), "created_at_ms": int(time.time() * 1000),
                "source": {"type": source}, "threat_class": "network", "bundle_versions": self.versions,
                "capture": {"packets": 0, "flows": 0, "arp_packets": 0, "devices": 0, "start": None, "end": None,
                            "duration_s": 0.0, "error": why},
                "detectors": [], "alerts": [], "policy": pol,
                "explanation": {"status": "template", "text": explain_v2.template(
                    {"threat_class": "network", "policy": pol, "signals": []})},
                "latency_ms": {"total": round((time.perf_counter() - t0) * 1e3, 2)}}
