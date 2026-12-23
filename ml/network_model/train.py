"""Train, calibrate and evaluate the flow classifier on CIC-IDS2017 (MachineLearningCSV).

    .venv/bin/python ml/network_model/train.py [--data ~/yuga_data/cicids2017] [--epochs 8]

Data: the 8 per-day CSVs of CIC-IDS2017 (Sharafaldin et al., ICISSP 2018), from the Hugging Face mirror
c01dsnap/CIC-IDS2017 at the commit in <data>/COMMIT (sha256 of every file in <data>/SHA256SUMS; fetch with
scripts/fetch_network_data.sh, which checks shared/network/cicids2017.SHA256SUMS). Cleaning: column names stripped; rows with NaN/inf rates set to 0 (what our extractor
writes for a zero-length flow); exact duplicate rows dropped; Heartbleed (11 rows) dropped.

Two evaluations, both reported in ml/eval/results/flow_v1.json and docs/NETWORK.md:
  A  random stratified split 70/15/15 (the usual CIC-IDS2017 protocol: optimistic, same days and same attacks)
  B  "unseen attacks": train on Monday-Thursday, test on Friday (DDoS, PortScan and Bot never seen in training).
     Models that score 99% on A often collapse on B (arch section 6); B is the honest number for new attacks.
The shipped model is A's (all attack families seen). Thresholds come from validation BENIGN scores only:
  flag = benign false-alarm rate 1%, high = 0.1% (per flow; the Sentinel then needs several flows per device).
Output: ml/models/flow_v1/{model.pt, spec.json, calibration.json}
"""
import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from torch import nn

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from core.network.flows import FEATURES                             # noqa: E402
from ml.network_model.model import FlowMLP, CLASSES, PORTS, n_params  # noqa: E402

OUT = ROOT / "ml" / "models" / "flow_v1"
RESULTS = ROOT / "ml" / "eval" / "results"
SEED = 20261222
LABEL_MAP = {"BENIGN": "benign", "DoS Hulk": "dos", "DoS GoldenEye": "dos", "DoS slowloris": "dos",
             "DoS Slowhttptest": "dos", "DDoS": "ddos", "PortScan": "portscan", "FTP-Patator": "bruteforce",
             "SSH-Patator": "bruteforce", "Bot": "bot", "Infiltration": "infiltration"}
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]


def load(data):
    frames = []
    for p in sorted(Path(data).glob("*.csv")):
        df = pd.read_csv(p, encoding="latin-1", low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        df = df[FEATURES + ["Label"]].copy()
        df["day"] = next(d for d in DAYS if p.name.lower().startswith(d.lower()))
        frames.append(df)
    df = pd.concat(frames, ignore_index=True)
    lab = df["Label"].astype(str).str.strip()
    lab = lab.where(~lab.str.startswith("Web Attack"), "webattack")
    df["y"] = lab.map(lambda s: "webattack" if s == "webattack" else LABEL_MAP.get(s))
    n0 = len(df)
    df = df[df["y"].notna()]
    X = df[FEATURES].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0)
    df = pd.concat([X.astype(np.float64), df[["y", "day"]]], axis=1)
    n1 = len(df)
    df = df.drop_duplicates(subset=FEATURES + ["y"])
    print(f"rows {n0:,} -> {n1:,} labelled -> {len(df):,} after dedup")
    return df.reset_index(drop=True)


def split_random(df, rng):
    idx = {"train": [], "val": [], "test": []}
    for _, g in df.groupby("y"):
        ii = rng.permutation(g.index.values)
        a, b = int(0.7 * len(ii)), int(0.85 * len(ii))
        idx["train"] += list(ii[:a]); idx["val"] += list(ii[a:b]); idx["test"] += list(ii[b:])
    return {k: np.array(v) for k, v in idx.items()}


def split_days(df, rng):
    tr = df.index[df["day"] != "Friday"].values
    te = df.index[df["day"] == "Friday"].values
    tr = rng.permutation(tr)
    a = int(0.85 * len(tr))
    return {"train": tr[:a], "val": tr[a:], "test": te}


def tensors(df, idx):
    X = torch.tensor(df.loc[idx, FEATURES].values, dtype=torch.float32)
    y = torch.tensor(df.loc[idx, "y"].map({c: i for i, c in enumerate(CLASSES)}).values, dtype=torch.long)
    return X, y


def fit(df, sp, epochs, dev, log):
    Xtr, ytr = tensors(df, sp["train"])
    m = FlowMLP()
    z = torch.sign(Xtr) * torch.log1p(torch.abs(torch.clamp(Xtr, -1e9, 1e12)))
    m.mean.copy_(z.mean(0))
    m.std.copy_(z.std(0).clamp_min(1e-3))
    m = m.to(dev)
    counts = torch.bincount(ytr, minlength=len(CLASSES)).float().clamp_min(1)
    w = (counts.sum() / counts) ** 0.5                  # 1/sqrt(freq): rare attacks matter, benign still dominates
    w = (w / w[0]).to(dev)
    opt = torch.optim.AdamW(m.parameters(), lr=2e-3, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, 2e-3, total_steps=epochs * (len(ytr) // 4096 + 1))
    lossf = nn.CrossEntropyLoss(weight=w)
    g = torch.Generator().manual_seed(SEED)
    for ep in range(epochs):
        m.train()
        perm = torch.randperm(len(ytr), generator=g)
        tot = 0.0
        for i in range(0, len(perm), 4096):
            b = perm[i:i + 4096]
            xb, yb = Xtr[b].to(dev), ytr[b].to(dev)
            opt.zero_grad()
            loss = lossf(m(xb), yb)
            loss.backward()
            opt.step(); sched.step()
            tot += loss.item() * len(b)
        log(f"  epoch {ep + 1}/{epochs} loss {tot / len(ytr):.4f}")
    return m.cpu().eval()


@torch.no_grad()
def logits(m, df, idx):
    X, y = tensors(df, idx)
    out = torch.cat([m(X[i:i + 65536]) for i in range(0, len(X), 65536)])
    return out, y


def temperature(lg, y):
    t = torch.ones(1, requires_grad=True)
    opt = torch.optim.LBFGS([t], lr=0.1, max_iter=200)

    def step():
        opt.zero_grad()
        l = nn.functional.cross_entropy(lg / t.clamp_min(0.05), y)
        l.backward()
        return l
    opt.step(step)
    return float(t.clamp_min(0.05).item())


def attack_score(lg, T):
    return 1.0 - torch.softmax(lg / T, dim=1)[:, 0]


def ece(score, is_attack, bins=15):
    s, a = score.numpy(), is_attack.numpy().astype(float)
    edges = np.linspace(0, 1, bins + 1)
    e = 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        k = (s >= lo) & (s < hi) if hi < 1 else (s >= lo)
        if k.any():
            e += k.mean() * abs(s[k].mean() - a[k].mean())
    return float(e)


def evaluate(lg, y, T, thr):
    s = attack_score(lg, T)
    att = y != 0
    out = {"n": int(len(y)), "n_benign": int((~att).sum()), "n_attack": int(att.sum()), "ece": round(ece(s, att), 4)}
    for band, t in thr.items():
        pred = s >= t
        out[band] = {"benign_fpr": round(float(pred[~att].float().mean()), 5),
                     "attack_recall": round(float(pred[att].float().mean()), 5),
                     "recall_by_class": {c: round(float(pred[y == i].float().mean()), 4)
                                         for i, c in enumerate(CLASSES) if i and (y == i).any()}}
    pred_cls = lg.argmax(1)
    out["family_accuracy_on_detected_attacks"] = round(float(
        (pred_cls[att & (s >= thr["flag"])] == y[att & (s >= thr["flag"])]).float().mean()), 4) if att.any() else None
    cm = np.zeros((len(CLASSES), len(CLASSES)), dtype=int)
    for a, b in zip(y.numpy(), pred_cls.numpy()):
        cm[a, b] += 1
    out["confusion_argmax"] = {"classes": CLASSES, "rows_true_cols_pred": cm.tolist()}
    return out


def run(df, sp, epochs, dev, log):
    m = fit(df, sp, epochs, dev, log)
    lv, yv = logits(m, df, sp["val"])
    T = temperature(lv, yv)
    sv = attack_score(lv, T)[yv == 0].numpy()
    thr = {"flag": float(np.quantile(sv, 0.99)), "high": float(np.quantile(sv, 0.999))}
    lt, yt = logits(m, df, sp["test"])
    return m, T, thr, evaluate(lt, yt, T, thr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(Path.home() / "yuga_data" / "cicids2017"))
    ap.add_argument("--epochs", type=int, default=8)
    a = ap.parse_args()
    torch.manual_seed(SEED)
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    t0 = time.time()
    df = load(a.data)
    counts = df["y"].value_counts().to_dict()
    print("classes:", counts)
    rng = np.random.default_rng(SEED)

    print("B: train Monday-Thursday, test Friday (DDoS, PortScan, Bot unseen)")
    _, Tb, thrb, resb = run(df, split_days(df, rng), a.epochs, dev, print)
    print(json.dumps({k: resb[k] for k in ("flag", "high", "ece")}, indent=1))

    print("A: random stratified 70/15/15")
    sp = split_random(df, np.random.default_rng(SEED))
    m, T, thr, res = run(df, sp, a.epochs, dev, print)
    print(json.dumps({k: res[k] for k in ("flag", "high", "ece")}, indent=1))

    OUT.mkdir(parents=True, exist_ok=True)
    torch.save({"cfg": m.cfg, "state_dict": m.state_dict()}, OUT / "model.pt")
    commit = (Path(a.data) / "COMMIT").read_text().strip() if (Path(a.data) / "COMMIT").exists() else None
    spec = {"name": "yuga-flow-mlp", "version": "1.0.0", "features": FEATURES, "classes": CLASSES, "ports": PORTS,
            "input": "core.network.flows.Flow.features() - 46 raw numbers, float32",
            "score": "1 - softmax(logits / temperature)[benign]", "params": n_params(m),
            "dataset": {"name": "CIC-IDS2017 MachineLearningCSV", "mirror": "huggingface.co/datasets/c01dsnap/CIC-IDS2017",
                        "commit": commit, "rows_after_dedup": len(df), "classes": counts}}
    json.dump(spec, open(OUT / "spec.json", "w"), indent=1)
    json.dump({"temperature": T, "thresholds": thr, "ece_test": res["ece"],
               "threshold_rule": "validation benign false-alarm rate 1% (flag) / 0.1% (high), per flow"},
              open(OUT / "calibration.json", "w"), indent=1)
    RESULTS.mkdir(parents=True, exist_ok=True)
    json.dump({"A_random_split": res, "B_unseen_friday": resb, "temperature": T, "thresholds": thr,
               "B_temperature": Tb, "B_thresholds": thrb, "rows": len(df), "classes": counts,
               "seconds": round(time.time() - t0)}, open(RESULTS / "flow_v1.json", "w"), indent=1)
    print(f"saved {OUT} ({n_params(m):,} params) in {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
