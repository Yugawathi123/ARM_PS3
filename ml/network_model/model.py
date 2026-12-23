"""Flow classifier: a small MLP over the 46 CICFlowMeter-style features of core/network/flows.py.

Everything after the raw features is inside the network, so the exported .pte takes the raw feature vector and the
Pi / phone need no preprocessing code to keep in sync:
    x -> clamp(-1e9, 1e12) -> sign(x) * log1p(|x|) -> (x - mean) / std            (46 numbers)
    destination port -> one-hot over PORTS (+ "other")                              (len(PORTS) + 1 numbers)
    -> Linear 128 -> ReLU -> Linear 64 -> ReLU -> Linear n_classes  (logits over CLASSES)
The raw port number itself is not a numeric input (port 80 vs 8080 is not "bigger"); only the one-hot.
Attack score = 1 - softmax(logits / T)[benign], T = temperature from validation.
"""
import torch
from torch import nn

CLASSES = ["benign", "dos", "ddos", "portscan", "bruteforce", "webattack", "bot", "infiltration"]
PORTS = [21, 22, 23, 25, 53, 80, 110, 123, 135, 137, 139, 143, 443, 445, 993, 3306, 3389, 5353, 8080, 8443]
CLASS_TEXT = {"dos": "a denial-of-service attack", "ddos": "a distributed denial-of-service attack",
              "portscan": "a port scan", "bruteforce": "password guessing (brute force)",
              "webattack": "a web attack (SQL injection, XSS or login guessing)", "bot": "botnet traffic",
              "infiltration": "an infiltration (attacker inside the network)"}
N_FEATURES = 46


class FlowMLP(nn.Module):
    def __init__(self, n_features=N_FEATURES, n_classes=len(CLASSES), hidden=(128, 64), dropout=0.1):
        super().__init__()
        self.register_buffer("mean", torch.zeros(n_features))
        self.register_buffer("std", torch.ones(n_features))
        self.register_buffer("ports", torch.tensor(PORTS, dtype=torch.float32))
        dims = [n_features + len(PORTS) + 1, *hidden]
        layers = []
        for a, b in zip(dims, dims[1:]):
            layers += [nn.Linear(a, b), nn.ReLU(), nn.Dropout(dropout)]
        layers.append(nn.Linear(dims[-1], n_classes))
        self.net = nn.Sequential(*layers)
        self.cfg = {"n_features": n_features, "n_classes": n_classes, "hidden": list(hidden), "dropout": dropout}

    def encode(self, x):
        x = torch.clamp(x, -1e9, 1e12)
        port = x[:, :1]
        z = torch.sign(x) * torch.log1p(torch.abs(x))
        z = (z - self.mean) / self.std
        onehot = (port == self.ports).to(z.dtype)
        other = 1.0 - onehot.sum(dim=1, keepdim=True)
        return torch.cat([z, onehot, other], dim=1)

    def forward(self, x):
        return self.net(self.encode(x))


def n_params(m):
    return sum(p.numel() for p in m.parameters())
