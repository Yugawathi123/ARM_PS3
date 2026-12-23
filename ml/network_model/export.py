"""Export the flow classifier.

    ~/et-env/bin/python ml/network_model/export.py

Writes
  ml/models/flow_v1/weights.json      plain weights for core/network/model.py (numpy; the Pi needs no PyTorch)
  artifacts/android/flow_v1.pte       ExecuTorch program (XNNPACK, fp32): features float32 (1, 46) -> logits (1, 8)
  artifacts/android/flow_v1.json      spec + calibration + sha256 of the .pte (what the phone needs)
  artifacts/parity/flow_v1_goldens.json  200 feature rows with the PyTorch logits (phone test: .pte within 1e-4)
and checks numpy == PyTorch == ExecuTorch runtime on those rows: |diff| / max(1, |logit|) < 1e-4 and attack score within 1e-5
(XNNPACK accumulates in a different order; logits reach ~1e3
on extreme rows, so an absolute bound would only measure float32 rounding).
"""
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.network_model.model import FlowMLP, n_params      # noqa: E402

M = ROOT / "ml" / "models" / "flow_v1"
OUT = ROOT / "artifacts" / "android"
PAR = ROOT / "artifacts" / "parity"


def load():
    ck = torch.load(M / "model.pt", map_location="cpu", weights_only=True)
    m = FlowMLP(**{k: (tuple(v) if k == "hidden" else v) for k, v in ck["cfg"].items()})
    m.load_state_dict(ck["state_dict"])
    return m.eval()


def sample_rows(n=200, seed=7):
    """Feature rows for the parity check: synthetic-capture flows (real extractor output) + random extremes."""
    from core.network import synth
    from core.network.flows import flows_from_packets
    from core.network.packets import read_pcap
    import tempfile
    rows = []
    with tempfile.TemporaryDirectory() as d:
        for name in ("port_scan", "brute_force", "syn_flood", "dns_tunnel", "beacon_backdoor"):
            p = Path(d) / f"{name}.pcap"
            synth.build(name).write(p)
            fl, _ = flows_from_packets(read_pcap(p))
            rows += [f.features() for f in fl[::max(1, len(fl) // 30)]][:30]
    rng = np.random.default_rng(seed)
    while len(rows) < n:
        r = rng.choice([0.0, 1.0, -1.0, 80.0, 443.0, 1e6, 1e9, 3.5e7, 65535.0], size=46)
        r[0] = rng.choice([22, 80, 443, 4444, 53, 61000])
        rows.append(r.tolist())
    return np.array(rows[:n], dtype=np.float32)


def main():
    m = load()
    sd = {k: v.numpy().tolist() for k, v in m.state_dict().items()}
    lin = [k[:-len(".weight")] for k in sd if k.startswith("net.") and k.endswith(".weight")]
    weights = {"mean": sd["mean"], "std": sd["std"], "ports": sd["ports"],
               "layers": [{"w": sd[k + ".weight"], "b": sd[k + ".bias"]} for k in lin]}
    spec = json.load(open(M / "spec.json"))
    cal = json.load(open(M / "calibration.json"))
    json.dump({**spec, **{"temperature": cal["temperature"], "thresholds": cal["thresholds"]}, "weights": weights},
              open(M / "weights.json", "w"))

    X = sample_rows()
    with torch.no_grad():
        ref = m(torch.tensor(X)).numpy()
    from core.network.model import FlowModel
    npy = FlowModel(M / "weights.json").logits(X)
    rel = lambda a: float((np.abs(a - ref) / np.maximum(1.0, np.abs(ref))).max())   # logits reach ~1e3 on extremes
    d_np = rel(npy)

    from executorch.backends.xnnpack.partition.xnnpack_partitioner import XnnpackPartitioner
    from executorch.exir import to_edge_transform_and_lower
    from executorch.runtime import Runtime
    ep = torch.export.export(m, (torch.zeros(1, 46),), strict=True)
    prog = to_edge_transform_and_lower(ep, partitioner=[XnnpackPartitioner()]).to_executorch()
    OUT.mkdir(parents=True, exist_ok=True)
    pte = OUT / "flow_v1.pte"
    pte.write_bytes(prog.buffer)
    meth = Runtime.get().load_program(prog.buffer).load_method("forward")
    et = np.concatenate([meth.execute([torch.tensor(X[i:i + 1])])[0].numpy() for i in range(len(X))])
    d_et = rel(et)
    sha = hashlib.sha256(prog.buffer).hexdigest()
    json.dump({**spec, "temperature": cal["temperature"], "thresholds": cal["thresholds"], "pte": pte.name,
               "pte_sha256": sha, "backend": "XNNPACK fp32", "inputs": ["features float32 (1,46)"],
               "outputs": ["logits float32 (1,8)"], "params": n_params(m)},
              open(OUT / "flow_v1.json", "w"), indent=1)
    PAR.mkdir(parents=True, exist_ok=True)
    json.dump({"rows": X.tolist(), "logits": ref.tolist()}, open(PAR / "flow_v1_goldens.json", "w"))
    print(f"flow_v1.pte {len(prog.buffer) / 1e3:.1f} KB sha {sha[:16]}; max rel |numpy-torch| {d_np:.2e}, "
          f"max rel |executorch-torch| {d_et:.2e}")
    T = cal["temperature"]
    score = lambda l: 1.0 - torch.softmax(torch.tensor(l, dtype=torch.float64) / T, 1)[:, 0].numpy()
    ds = float(max(np.abs(score(npy) - score(ref)).max(), np.abs(score(et) - score(ref)).max()))
    print(f"max |attack score diff| {ds:.2e}")
    assert d_np < 1e-4 and d_et < 1e-4 and ds < 1e-5, "parity failed"


if __name__ == "__main__":
    main()
