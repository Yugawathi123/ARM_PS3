"""Train, calibrate and evaluate the DGA domain model (dga_v1): char-CNN on the registrable domain (eTLD+1).

Same CharCNN / training loop as the message and URL models (ml/common). Digits are kept (map_digits off): hex and
digit patterns are part of what makes many DGA names look random.

Weights: the two classes get equal total weight, and every DGA family the same share of the DGA weight, so large
families (3,000 domains) cannot drown small ones (48 domains).

Calibration: temperature on validation. Thresholds on VALIDATION benign domains:
  flag  = lowest threshold whose benign FPR is <= 1% at the upper end of its one-sided 95% confidence range, so a new
          set of benign names is unlikely to go over 1% (requirement: benign FPR <= 1%)
  high  = lowest threshold with benign FPR <= 0.1%
Test = benign test domains + 12 DGA families never seen in training (ml/dga_model/build_dataset.py).

Writes ml/models/dga_v1/{model.pt, spec.json, calibration.json, train_log.txt} and ml/eval/results/dga_v1.json
Run: .venv/bin/python ml/dga_model/train.py
"""
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.paths import DATA_PROCESSED, MODELS                      # noqa: E402
from ml.common.charcnn import encode, build_vocab, save_spec    # noqa: E402
from ml.common import fit                                       # noqa: E402

OUT = MODELS / "dga_v1"
RESULTS = ROOT / "ml" / "eval" / "results"
SPEC = {"name": "yuga-dga-charcnn", "version": "1.0.0", "max_len": 64, "map_digits": False, "digit_run_cap": 0,
        "input": "core.url.normalize.parse('http://' + host + '/').etld1 (lower-case, punycode)",
        "pad_id": 0, "unk_id": 1, "vocab_min_count": 5}
MODEL_KW = dict(emb=32, c1=64, k1=3, branches=(3, 5, 7), c2=64, dropout=0.2)
FLAG_FPR, HIGH_FPR = 0.01, 0.001


def fpr_with_margin(limit, n, z=1.645):
    """The largest validation FPR whose one-sided 95% upper bound (normal approximation, n benign names) is <= limit."""
    lo, hi = 0.0, limit
    for _ in range(50):
        m = (lo + hi) / 2
        lo, hi = (m, hi) if m + z * (m * (1 - m) / n) ** 0.5 <= limit else (lo, m)
    return lo


def weights(rows):
    fam = Counter(r["family"] for r in rows if r["label"] == "dga")
    n_b = sum(r["label"] == "benign" for r in rows)
    w = []
    for r in rows:
        if r["label"] == "benign":
            w.append(1.0)
        else:                                   # DGA total weight = benign total weight, split equally by family
            w.append(n_b / len(fam) / fam[r["family"]])
    return np.array(w, dtype=np.float32)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    logf = open(OUT / "train_log.txt", "w")

    def log(s):
        print(s)
        logf.write(s + "\n")
        logf.flush()

    rows = [json.loads(l) for l in open(DATA_PROCESSED / "dga.jsonl", encoding="utf-8")]
    spec = dict(SPEC)
    spec["vocab"] = build_vocab([r["domain"] for r in rows if r["split"] == "train"], SPEC["vocab_min_count"],
                                SPEC["map_digits"])
    log(f"vocab: {len(spec['vocab'])} code points")

    def arrays(split):
        sub = [r for r in rows if r["split"] == split]
        X = np.array([encode(r["domain"], spec) for r in sub], dtype=np.int64)
        y = np.array([1 if r["label"] == "dga" else 0 for r in sub], dtype=np.float32)
        return sub, X, y

    tr, Xtr, ytr = arrays("train")
    va, Xva, yva = arrays("val")
    te, Xte, yte = arrays("test")
    log(f"train {len(tr)}  val {len(va)}  test {len(te)}")
    model, best = fit.train(Xtr, ytr, weights(tr), Xva, yva, len(spec["vocab"]), MODEL_KW, epochs=10, bs=512,
                            lr=3e-3, patience=3, log=log)
    torch.save({"state_dict": model.state_dict(), "cfg": model.cfg}, OUT / "model.pt")
    save_spec(spec, OUT / "spec.json")

    zv, zt = fit.logits(model, Xva), fit.logits(model, Xte)
    T = fit.fit_temperature(zv, yva)
    pv, pt = fit.sigmoid(zv / T), fit.sigmoid(zt / T)
    t_flag = fit.threshold_for_fpr(pv[yva == 0], fpr_with_margin(FLAG_FPR, int((yva == 0).sum())))
    t_high = fit.threshold_for_fpr(pv[yva == 0], HIGH_FPR)
    cal = {"temperature": T, "thresholds": {"flag": t_flag, "high": t_high},
           "chosen_on": f"validation benign, FPR <= {FLAG_FPR} with 95% margin (flag) / {HIGH_FPR} (high)"}
    cal["ece"] = fit.ece(pv, yva)
    json.dump(cal, open(OUT / "calibration.json", "w"), indent=1)

    res = {"model": "dga_v1", "params": sum(p.numel() for p in model.parameters()), "temperature": T,
           "thresholds": cal["thresholds"], "val": {"flag": fit.metrics(pv, yva, t_flag)},
           "test": {"flag": fit.metrics(pt, yte, t_flag), "high": fit.metrics(pt, yte, t_high)},
           "test_per_family": {}, "test_benign_false_alarms": []}
    fam = np.array([r["family"] for r in te])
    for f in sorted(set(fam) - {"majestic"}):
        m = fam == f
        res["test_per_family"][f] = {"n": int(m.sum()), "recall_flag": float((pt[m] >= t_flag).mean()),
                                     "recall_high": float((pt[m] >= t_high).mean()),
                                     "examples_missed": [te[i]["domain"] for i in np.where(m & (pt < t_flag))[0][:5]]}
    ben = np.where(yte == 0)[0]
    top = ben[np.argsort(-pt[ben])][:30]
    res["test_benign_false_alarms"] = [{"domain": te[i]["domain"], "p": round(float(pt[i]), 4)} for i in top
                                       if pt[i] >= t_flag]
    RESULTS.mkdir(parents=True, exist_ok=True)
    json.dump(res, open(RESULTS / "dga_v1.json", "w"), indent=1)
    for k in ("flag", "high"):
        m = res["test"][k]
        log(f"test {k}: recall {m['recall']:.4f}  benign FPR {m['fpr']:.4f}  precision {m['precision']:.4f}  "
            f"tp {m['tp']} fp {m['fp']} tn {m['tn']} fn {m['fn']}  roc_auc {m.get('roc_auc', 0):.4f}")
    for f, v in res["test_per_family"].items():
        log(f"  held-out {f:12s} n={v['n']:5d}  recall flag {v['recall_flag']:.3f}  high {v['recall_high']:.3f}")
    log(f"T={T:.3f} thresholds {cal['thresholds']}")


if __name__ == "__main__":
    main()


def load_model():
    """(model, spec) of the trained dga_v1, for parity_test.py."""
    from ml.common.charcnn import CharCNN, load_spec
    ck = torch.load(OUT / "model.pt", map_location="cpu")
    cfg = dict(ck["cfg"])
    m = CharCNN(cfg.pop("vocab_size"), **cfg)
    m.load_state_dict(ck["state_dict"])
    return m.eval(), load_spec(OUT / "spec.json")
