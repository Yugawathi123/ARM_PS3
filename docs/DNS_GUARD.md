# DNS Guard (network monitoring on the phone)

Status: N2 done (DGA model). N3 (app) and N4 (phone measurements) follow below as they are built.

## DGA model (`dga_v1`)

Char-CNN (same architecture and training code as the message and URL models), 69,313 parameters,
`dga_v1.pte` 0.30 MB (XNNPACK fp32). Input: the registrable domain (eTLD+1), lower-case punycode, up to 64 characters.
Training data and licences: `docs/data_cards/dga_dataset.md`. Code: `ml/dga_model/`.

- Calibration: temperature 1.088 (validation).
- Thresholds, chosen on validation benign domains:
  - flag 0.4920: validation FPR 1.00%, target ≤ 1%.
  - high 0.9763: target ≤ 0.1%.

### Test: 29,817 benign domains + 27,934 domains of 12 DGA families never seen in training

| Threshold | TP | FP | TN | FN | Recall (held-out families) | Benign FPR | Precision |
|---|---|---|---|---|---|---|---|
| flag | 19,088 | 308 | 29,509 | 8,846 | 68.33% | 1.03% | 98.41% |
| high | 15,910 | 31 | 29,786 | 12,024 | 56.96% | 0.10% | 99.81% |

- ROC AUC 0.9226, PR AUC 0.9377.
- Precision depends on the test mix: about half the test domains are DGA here, but far fewer are on a real phone.
- **Benign FPR on test is 1.03% at the flag threshold, just above the 1% target.** The threshold was
  fixed on validation before looking at the test set, and it was not retuned afterwards.
- On the phone, domains on the allowlist (top 10k sites) never reach the model, and a flag alone is only SUSPICIOUS,
  so the false alarms a user sees must be measured on the phone (N4).
- Without the two word-list families: 18,901/21,934 = 86.2% recall (flag), 72.5% (high).

| Held-out family | Domains | Recall (flag) | Recall (high) |
|---|---|---|---|
| corebot | 1,920 | 100.0% | 99.8% |
| sharkbot | 336 | 100.0% | 99.7% |
| chinad | 3,000 | 98.9% | 95.0% |
| qakbot | 3,000 | 98.2% | 90.9% |
| necurs | 3,000 | 96.1% | 87.1% |
| tinba | 2,211 | 95.8% | 81.4% |
| mydoom | 1,499 | 89.9% | 72.8% |
| padcrypt | 1,152 | 89.3% | 71.0% |
| symmi | 2,816 | 89.1% | 53.5% |
| pushdo | 3,000 | 28.2% | 8.0% |
| nymaim2 | 3,000 | 3.8% | 0.4% |
| suppobox | 3,000 | 2.4% | 0.1% |

Weak spot, not hidden: **word-list DGAs** (suppobox, nymaim2) join dictionary words (`forwardguard.net`), which a
character model cannot tell apart from real names: 2–4% recall. Beaconing and known-bad checks are the only other lines of defence there.

Some test "benign" domains the model flags look random themselves (`ccvjsjjkkkliuwyys.com`, `qxwdjzcl.com`).
Majestic ranks 100k–300k contain such names, and some may really be malicious, so the true FPR may be a little lower.

Parity:
- `.pte` vs PyTorch on 200 domains: max logit difference 9.5e-6 (`ml/eval/results/parity.json`).
- Kotlin encoder ids identical (`CharEncoderParityTest.dgaIdsMatchPython`).
- On the phone: `OnDeviceTest` (run when a phone is connected).
