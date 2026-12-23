"""Flow classifier at run time: the exported MLP in numpy (no PyTorch needed on the Pi).

Same maths as ml/network_model/model.py FlowMLP (checked to 1e-4 against PyTorch and the ExecuTorch .pte by
ml/network_model/export.py). The phone runs artifacts/android/flow_v1.pte through ExecuTorch instead.
"""
import json
from functools import lru_cache
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
WEIGHTS = ROOT / "ml" / "models" / "flow_v1" / "weights.json"


class FlowModel:
    def __init__(self, path=WEIGHTS):
        d = json.load(open(path))
        w = d["weights"]
        self.name, self.version = d["name"], d["version"]
        self.classes = d["classes"]
        self.temperature = float(d["temperature"])
        self.thr = d["thresholds"]
        self.mean = np.array(w["mean"], dtype=np.float32)
        self.std = np.array(w["std"], dtype=np.float32)
        self.ports = np.array(w["ports"], dtype=np.float32)
        self.layers = [(np.array(l["w"], dtype=np.float32), np.array(l["b"], dtype=np.float32)) for l in w["layers"]]

    def logits(self, X):
        x = np.clip(np.asarray(X, dtype=np.float32), -1e9, 1e12)
        port = x[:, :1]
        z = np.sign(x) * np.log1p(np.abs(x))
        z = (z - self.mean) / self.std
        oh = (port == self.ports).astype(np.float32)
        h = np.concatenate([z, oh, 1.0 - oh.sum(1, keepdims=True)], axis=1)
        for i, (W, b) in enumerate(self.layers):
            h = h @ W.T + b
            if i < len(self.layers) - 1:
                h = np.maximum(h, 0.0)
        return h

    def score(self, X):
        """-> (attack score per row, most likely attack family per row, band per row)"""
        lg = self.logits(X) / self.temperature
        lg = lg - lg.max(1, keepdims=True)
        p = np.exp(lg)
        p /= p.sum(1, keepdims=True)
        s = 1.0 - p[:, 0]
        fam = [self.classes[1 + int(i)] for i in p[:, 1:].argmax(1)]
        band = ["high" if v >= self.thr["high"] else "flag" if v >= self.thr["flag"] else "none" for v in s]
        return s, fam, band


@lru_cache(maxsize=1)
def default_model():
    return FlowModel() if WEIGHTS.exists() else None
