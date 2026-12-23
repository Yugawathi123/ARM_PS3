"""False alarms of the threat-feed Bloom filter on popular domains, and its hits on the URL test set.

A feed hit is policy row 2 (HIGH_RISK), so a wrong hit on a popular site is the worst false alarm the app can make.

  tranco_filter   every domain in the Tranco top 1M (ml/data/raw/tranco.csv), homepage form https://<domain>/,
                  looked up in the filter alone. Any hit is a false alarm.
  tranco_engine   the full engine (rules + URL model + feed + policy) on a fixed Tranco sample:
                  ranks 1-5000 and 5000 random ranks above 5000 (seed 7). Counts every verdict.
                  Note: Tranco homepages are also in the URL model's training data (tranco_home rows),
                  so this is a check for regressions, not an unbiased false-alarm estimate.
  urls_test_time  how many URL test-set rows (reports after 2026-10-01) the filter matches.

Run: .venv/bin/python ml/eval/eval_feed.py --feed PATH --label NAME [--no-engine]
     -> ml/eval/results/feed_<NAME>.json
"""
import argparse
import csv
import json
import random
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from core.url import normalize                       # noqa: E402
from core.url.bloom import Bloom, lookup             # noqa: E402
from ml.paths import DATA_RAW, DATA_PROCESSED        # noqa: E402

RESULTS = ROOT / "ml" / "eval" / "results"


def tranco():
    with open(DATA_RAW / "tranco.csv", newline="") as f:
        return [(int(r[0]), r[1].strip().lower()) for r in csv.reader(f)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--feed", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--no-engine", action="store_true")
    a = ap.parse_args()
    bloom = Bloom.load(a.feed)
    out = {"feed": a.feed, "feed_keys": bloom.n, "feed_bytes": Path(a.feed).stat().st_size}

    t = time.time()
    tr = tranco()
    hits = []
    for rank, d in tr:
        info = normalize.parse(f"https://{d}/")
        k = lookup(bloom, info) if info.valid else None
        if k:
            hits.append({"rank": rank, "domain": d, "key": k})
    out["tranco_filter"] = {"n": len(tr), "hits": len(hits), "hit_rate": len(hits) / len(tr),
                            "hits_top_10k": sum(h["rank"] <= 10000 for h in hits),
                            "examples": hits[:50], "seconds": round(time.time() - t, 1)}

    if not a.no_engine:
        from core.engine import Engine
        E = Engine(feed_path=a.feed)
        rest = [x for x in tr if x[0] > 5000]
        sample = tr[:5000] + random.Random(7).sample(rest, 5000)
        t = time.time()
        verdicts, bad = Counter(), []
        for rank, d in sample:
            ev = E.analyze(f"https://{d}/", source="paste")
            v = ev["policy"]["verdict"]
            verdicts[v] += 1
            if v in ("HIGH_RISK", "SUSPICIOUS"):
                bad.append({"rank": rank, "domain": d, "verdict": v})
        out["tranco_engine"] = {"n": len(sample), "verdicts": dict(verdicts),
                                "high_risk": verdicts["HIGH_RISK"], "suspicious": verdicts["SUSPICIOUS"],
                                "false_alarms": bad[:60], "seconds": round(time.time() - t, 1)}

    by = {"phishing": Counter(), "benign": Counter()}
    for line in open(DATA_PROCESSED / "urls.jsonl", encoding="utf-8"):
        r = json.loads(line)
        if r["split"] != "test_time":
            continue
        info = normalize.parse(r["url"])
        by[r["label"]][(lookup(bloom, info) if info.valid else None) or "none"] += 1
    out["urls_test_time"] = {lab: {"n": sum(c.values()), "hit": sum(v for k, v in c.items() if k != "none"),
                                   "by_key": dict(c)} for lab, c in by.items()}

    RESULTS.mkdir(parents=True, exist_ok=True)
    p = RESULTS / f"feed_{a.label}.json"
    json.dump(out, open(p, "w"), indent=1)
    print(json.dumps({k: ({x: y for x, y in v.items() if x not in ("examples", "false_alarms")}
                          if isinstance(v, dict) else v) for k, v in out.items()}, indent=1))


if __name__ == "__main__":
    main()
