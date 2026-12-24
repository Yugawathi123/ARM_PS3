"""DNS Guard golden suite: every case in shared/golden/dns_cases.jsonl must get its expected verdict (100%), every
evidence object must validate against shared/schema/evidence_v2.json, and benign cases must never be shown.
Also writes artifacts/android/dns_goldens.json (each case's per-event outputs) for the Kotlin parity test.

Without the DGA weights (CI) the DGA cases are skipped and reported, never counted as passed.
Run: .venv/bin/python tests/run_dns_golden.py
"""
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.network.dns_guard import DnsGuard, load_dga_scorer      # noqa: E402

SCHEMA = json.load(open(ROOT / "shared" / "schema" / "evidence_v2.json"))
TEST_DOMAINS = ("guard-test.yuga.invalid",)


def main():
    import jsonschema
    cases = [json.loads(l) for l in open(ROOT / "shared" / "golden" / "dns_cases.jsonl", encoding="utf-8")]
    dga0, cal = load_dga_scorer()
    probs = {}

    def dga(d):                  # records every score so the Kotlin test can replay the model (no ExecuTorch on JVM)
        probs[d] = dga0(d)
        return probs[d]
    if dga0 is None:
        dga = None
    fails, skipped, verdicts, out = [], [], Counter(), []
    for c in cases:
        if dga is None and ("dga" in c["id"]):
            skipped.append(c["id"])
            continue
        g = DnsGuard(dga=dga, dga_cal=cal, test_domains=TEST_DOMAINS) if dga else \
            DnsGuard(dga=None, dga_cal={"thresholds": {"flag": 2, "high": 2}}, test_domains=TEST_DOMAINS)
        steps = []
        for k, e in enumerate(c["events"]):
            ev = g.process(e, event_id=f"00000000-0000-4000-8000-{k:012d}", fail=frozenset(c.get("fail", [])))
            ev.pop("latency_ms")
            for d in ev["detectors"]:
                d.pop("latency_ms")
            jsonschema.validate({**{k2: v for k2, v in ev.items() if k2 not in ("threat_class", "show")},
                                 "latency_ms": {"total": 0.0}, "detectors": [{**d, "latency_ms": 0} for d in ev["detectors"]]},
                                SCHEMA)
            steps.append({"verdict": ev["policy"]["verdict"], "rule_id": ev["policy"]["rule_id"],
                          "signals": [[s["id"], s.get("severity") or s.get("band"), s["fact"]] for s in ev["signals"]],
                          "dga_score": next((s["calibrated_score"] for s in ev["signals"] if s["id"] == "ml.dga"), None),
                          "detectors": [[d["id"], d["status"]] for d in ev["detectors"]],
                          "headline": ev["explanation"]["text"]["headline"],
                          "actions": ev["explanation"]["text"]["action_ids"], "show": ev["show"]})
        rank = {"HIGH_RISK": 0, "SUSPICIOUS": 1, "INCONCLUSIVE": 2, "SAFE_UNVERIFIED": 3}
        last = min(steps, key=lambda s: rank[s["verdict"]]) if c.get("judge") == "worst" else steps[-1]
        verdicts[f"{c['label']}:{last['verdict']}"] += 1
        ok = last["verdict"] == c["expect"] and not (c["label"] == "benign" and any(s["show"] for s in steps))
        if not ok:
            fails.append((c["id"], c["expect"], last["verdict"], last["signals"]))
        out.append({"id": c["id"], "fail": c.get("fail", []), "events": c["events"], "steps": steps})
    (ROOT / "artifacts" / "android").mkdir(parents=True, exist_ok=True)
    json.dump({"test_domains": list(TEST_DOMAINS), "dga_probs": probs, "dga_thresholds": cal["thresholds"] if cal else None,
               "cases": out}, open(ROOT / "artifacts" / "android" / "dns_goldens.json", "w"))
    for f in fails:
        print("FAIL", f)
    n = len(cases) - len(skipped)
    labels = Counter(c["label"] for c in cases)
    print(f"{n - len(fails)}/{n} DNS golden cases passed ({dict(labels)}; skipped without DGA weights: {len(skipped)})")
    print("verdicts:", dict(verdicts))
    json.dump({"passed": n - len(fails), "run": n, "skipped": skipped, "failures": fails, "verdicts": dict(verdicts),
               "labels": dict(labels)}, open(ROOT / "ml" / "eval" / "results" / "dns_golden.json", "w"), indent=1)
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
