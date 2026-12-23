"""Build the DGA dataset: benign registrable domains vs domains produced by malware DGA re-implementations.

Model input = the registrable domain (eTLD+1, Public Suffix List incl. private suffixes, via core.url.normalize),
because a DGA registers its own domains: "nk87xa830qjs.ddns.net" stays whole (ddns.net is a private suffix),
"rr3---sn-ab5.googlevideo.com" becomes "googlevideo.com". On the phone the same function runs before the model.

Benign = Majestic Million (CC BY 3.0, ml/data/raw/majestic/), ranks 1..BENIGN_TOP, hosts reduced to eTLD+1
         (the list holds 102,820 real subdomains; those on private suffixes such as *.github.io stay distinct).
         Removed: any eTLD+1 that a DGA family also produced, or that Phishing.Database lists.
DGA    = ml/data/raw/dga_generated/<family>.txt (ml/dga_model/generate_dga.py, synthetic=true).

Splits (whole DGA families are held out, so test recall measures generalisation to unseen algorithms):
  DGA, TEST_FAMILIES       -> test only
  DGA, other families      -> train 90% / val 10% (random by domain)
  benign                   -> train 80% / val 10% / test 10% (random by eTLD+1)

Writes ml/data/processed/dga.jsonl (domain, label, family, split, synthetic) and dga_report.json
Run: .venv/bin/python ml/dga_model/build_dataset.py
"""
import csv
import json
import random
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from core.url import normalize                       # noqa: E402
from ml.paths import DATA_RAW, DATA_PROCESSED        # noqa: E402

BENIGN_TOP = 300_000
# held out: two word-list DGAs, hex/arithmetic ones, a dynamic-DNS one, and several letter-only ones
TEST_FAMILIES = ("suppobox", "nymaim2", "qakbot", "necurs", "corebot", "sharkbot", "pushdo", "tinba", "symmi",
                 "padcrypt", "chinad", "mydoom")
SEED = 7


def etld1(host):
    info = normalize.parse(f"http://{host.strip().lower()}/")
    return info.etld1 if info.valid and info.etld1 and not info.is_ip else None


def main():
    rng = random.Random(SEED)
    gen = DATA_RAW / "dga_generated"
    manifest = json.load(open(gen / "manifest.json"))
    dga = {}
    for fam in sorted(manifest["families"]):
        doms = [etld1(l) for l in (gen / f"{fam}.txt").read_text().split()]
        dga[fam] = list(dict.fromkeys(d for d in doms if d))
    dga_all = {d for v in dga.values() for d in v}

    pdb = set()
    for f in sorted((DATA_RAW / "phishing_database").glob("phishing-domains-ACTIVE_*.txt"))[-1:]:
        pdb = {etld1(l) for l in f.read_text(errors="replace").split() if l and not l.startswith("#")}
    maj = sorted((DATA_RAW / "majestic").glob("majestic_million_*.csv"))[-1]
    benign, dropped = [], Counter()
    seen = set()
    with open(maj, newline="", encoding="utf-8", errors="replace") as f:
        rd = csv.reader(f)
        next(rd)
        for row in rd:
            if int(row[0]) > BENIGN_TOP:
                break
            d = etld1(row[2])
            if not d or d in seen:
                dropped["invalid" if not d else "duplicate_etld1"] += 1
                continue
            seen.add(d)
            if d in dga_all:
                dropped["also_dga"] += 1
            elif d in pdb:
                dropped["on_phishing_database"] += 1
            else:
                benign.append(d)

    rows = []
    rng.shuffle(benign)
    n = len(benign)
    for i, d in enumerate(benign):
        rows.append({"domain": d, "label": "benign", "family": "majestic",
                     "split": "train" if i < 0.8 * n else ("val" if i < 0.9 * n else "test"), "synthetic": False})
    for fam, doms in dga.items():
        if fam in TEST_FAMILIES:
            rows += [{"domain": d, "label": "dga", "family": fam, "split": "test", "synthetic": True} for d in doms]
        else:
            doms = doms[:]
            rng.shuffle(doms)
            k = int(round(0.9 * len(doms)))
            rows += [{"domain": d, "label": "dga", "family": fam, "split": "train" if i < k else "val",
                      "synthetic": True} for i, d in enumerate(doms)]
    # a domain must not appear in two splits (a DGA domain shared by a train and a test family goes to test only)
    test_doms = {r["domain"] for r in rows if r["split"] == "test"}
    before = len(rows)
    rows = [r for r in rows if r["split"] == "test" or r["domain"] not in test_doms]
    DATA_PROCESSED.mkdir(parents=True, exist_ok=True)
    with open(DATA_PROCESSED / "dga.jsonl", "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    report = {"benign_source": f"{maj.name} ranks 1..{BENIGN_TOP}", "benign_dropped": dict(dropped),
              "dga_source": manifest["source"], "dga_commit": manifest["commit"],
              "families": {fam: len(v) for fam, v in dga.items()}, "test_families": list(TEST_FAMILIES),
              "removed_cross_split_duplicates": before - len(rows),
              "by_split_label": {f"{s}|{l}": c for (s, l), c in sorted(Counter((r["split"], r["label"])
                                                                                for r in rows).items())}}
    json.dump(report, open(DATA_PROCESSED / "dga_report.json", "w"), indent=1)
    print(json.dumps({k: v for k, v in report.items() if k != "families"}, indent=1))


if __name__ == "__main__":
    main()
