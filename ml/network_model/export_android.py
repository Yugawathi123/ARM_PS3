"""Export the network detector for the Android app (threat/net/), so the phone uses the SAME rules, lists, feed,
model spec, actions and wording as core/network/.

    .venv/bin/python ml/network_model/export_android.py        (after ml/network_model/export.py)

artifacts/android/ (shipped)
  net_v1.json        net_rules.yaml (as loaded), policy groups, IP feed, flow model spec (classes, temperature,
                     thresholds, aggregation), network action catalog, template headlines, class wording
  net_demo.pcap      a 3-minute demo capture (home traffic + port scan, SSH brute force, DNS tunnel, ARP spoof)
artifacts/android/ (test only; JVM parity test EngineNetParityTest)
  net_captures/<scenario>.pcap   every synthetic scenario with a 3-minute benign background
  net_goldens.json   Python's flows (every feature), rule signals, ML logits per flow, alerts and verdicts
  flow_v1_weights.json  the MLP weights (the JVM test scores flows in Kotlin; the phone uses flow_v1.pte)
"""
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from core import explain_v2, policy_v2                       # noqa: E402
from core.network import rules as R, synth                    # noqa: E402
from core.network.engine import NetEngine, CLASS_TEXT          # noqa: E402
from core.network.flows import flows_from_packets, FEATURES    # noqa: E402
from core.network.model import WEIGHTS                         # noqa: E402
from core.network.packets import read_pcap                     # noqa: E402

ART = ROOT / "artifacts" / "android"


def main():
    cfg = dict(R.load())
    cfg.pop("by_id")
    feed, feed_name = R.load_feed()
    pol, group_of = policy_v2.load_policy()
    w = json.load(open(WEIGHTS))
    cat = explain_v2.catalog()
    eng = NetEngine()
    out = {
        "schema": "net-1.0.0", "bundle_versions": eng.versions, "rules": cfg,
        "feed": {"name": feed_name, "ips": sorted(feed)},
        "policy_group_of": group_of,
        "model": {"name": w["name"], "version": w["version"], "features": FEATURES, "classes": w["classes"],
                  "temperature": w["temperature"], "thresholds": w["thresholds"], "class_text": CLASS_TEXT},
        "explain": {"actions": cat["network_actions"], "defaults": cat["network_defaults"],
                    "offer": cat["network_offer"], "headlines": explain_v2.TEMPLATE_HEADLINE_NET,
                    "unsupported": "This capture can't be read (empty or not a pcap file).",
                    "max_cards": explain_v2.MAX_CARDS, "max_reasons": explain_v2.LIMITS["reasons"],
                    "severity_order": explain_v2.SEVERITY_ORDER},
    }
    ART.mkdir(parents=True, exist_ok=True)
    json.dump(out, open(ART / "net_v1.json", "w", encoding="utf-8"), indent=1)
    shutil.copy(WEIGHTS, ART / "flow_v1_weights.json")
    synth.build("demo", minutes=3).write(ART / "net_demo.pcap")

    capdir = ART / "net_captures"
    paths = synth.write_all(capdir, minutes=3)
    gold = {"scenarios": {}}
    for name, p in paths.items():
        fl, t = flows_from_packets(read_pcap(p))
        import numpy as np
        lg = eng.model.logits(np.array([f.features() for f in fl], dtype=np.float32)) if fl else []
        rep = eng.analyze_pcap(p)
        gold["scenarios"][name] = {
            "packets": t.n_packets, "arp": len(t.arp),
            "flows": [{**f.summary(), "attempt": f.attempt, "half_open": f.half_open, "answered": f.answered,
                       "features": f.features()} for f in fl],
            "logits": [list(map(float, r)) for r in lg],
            "signals": [{k: s[k] for k in ("id", "severity", "fact", "actor", "target", "count")}
                        for s in R.signals(fl, t.arp)],
            "verdict": rep["policy"]["verdict"],
            "alerts": [{"actor": a["actor"], "verdict": a["policy"]["verdict"],
                        "signals": [{k: s.get(k) for k in ("id", "severity", "band", "fact")} for s in a["signals"]],
                        "headline": a["explanation"]["text"]["headline"],
                        "action_ids": a["explanation"]["text"]["action_ids"]} for a in rep["alerts"]]}
    json.dump(gold, open(ART / "net_goldens.json", "w"))
    print(f"net_v1.json ({len(feed)} feed IPs), net_demo.pcap {(ART / 'net_demo.pcap').stat().st_size // 1024} KB, "
          f"{len(paths)} test captures, goldens: " +
          ", ".join(f"{k}={v['verdict']}" for k, v in gold["scenarios"].items()))


if __name__ == "__main__":
    main()
