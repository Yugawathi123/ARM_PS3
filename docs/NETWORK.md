# Network intrusion detection (Expose Sentinel + Expose network check)

This part of the project covers the requirement to monitor and classify network traffic for anomalies and
intrusions. It runs entirely offline on Arm edge hardware:

## Summary

| Part | Role | State |
|---|---|---|
| Live Network Guard on the phone ([DNS_GUARD.md](DNS_GUARD.md)) | **Main** | Watches the site names apps look up. Tested on one Android phone |
| Capture-file check (Settings → Advanced tools) | Secondary | Checks a .pcap the user picks |
| Raspberry Pi 5 Sentinel | Optional, **paused** | **Not tested on a real Pi** |

- The attack examples used to test the capture check and the Sentinel are **synthetic** (generated), not real attacks.
- The flow model's 99.92% attack recall is on a random split of CIC-IDS2017. It is **50.6% on unseen attack days** and **0.6% on unseen port scans**.
- Where Llama explains network alerts: on the phone, for a Network Guard warning when you tap "Explain in plain words" (not for data-use warnings or the demo); on a PC or Pi with `--llama`. The phone's capture-file check shows the fixed template only.
- On the PC, Llama's network explanations **passed the validator 6 of 8 times**, on synthetic attack examples. Hand review found two of the six accepted answers wrong: one **called the victim the attacker** (distributed SYN flood), and one said "open ports" where most were refused.


| Where | What | How it gets traffic |
|---|---|---|
| **Raspberry Pi 5 (Arm Linux)**: `sentinel/yuga_sentinel.py` | Live monitoring of a home or small-office network, LAN dashboard, Llama explanations | Raw socket (AF_PACKET) on the Pi's interface: the Pi as Wi-Fi access point / gateway, or plugged into a switch mirror port |
| **Android phone**: Expose app, Settings → Advanced tools → "Analyse a capture file" | Checks a capture file (.pcap / .pcapng) the user picks. The flow model was trained on CIC-IDS2017 (office network, not phone traffic) and is used only here, never for the live Guard | System file picker (no storage permission); live monitoring on the phone is the DNS Guard, [DNS_GUARD.md](DNS_GUARD.md) |
| **Any PC** (x86 or Arm): same script | Check or replay a capture, benchmark | `--pcap` / `--replay` |

All three use the same engine and the same files: `shared/network/net_rules.yaml`, the flow model
(`ml/models/flow_v1`, `flow_v1.pte` on the phone), the policy table (`shared/policy/policy.yaml`) and the
network action catalogue (`shared/llm/action_catalog.yaml`). The Kotlin port (`android/.../threat/net/`) gives
exactly the same results as the Python engine (`core/network/`) on every test capture (see Parity).

## Pipeline

```
packets (pcap file, or live AF_PACKET socket)
  -> core/network/packets.py   header-only parser: Ethernet/VLAN/SLL/SLL2/NULL/RAW, ARP, IPv4, IPv6 (+ext headers),
                               TCP/UDP/ICMP, DNS question name, cleartext-login markers. No payload is stored.
  -> core/network/flows.py     bidirectional flows with CICFlowMeter-style features (46 of the CIC-IDS2017 columns)
  -> detectors (each in a guard: a failure gives no evidence plus an INCONCLUSIVE floor, never risk)
       net_rules   behaviour rules over 60 s sliding windows (30 s hop) + whole-capture rules   (core/network/rules.py)
       flow_model  MLP on each flow's features, aggregated per device                          (core/network/model.py)
  -> policy v2.1 (the same table as messages and links), once per device ("actor")
  -> explanation: fixed template at once; Llama 3.2 1B (ExecuTorch, CPU) may rewrite the headline and pick actions,
     but only if the shared validator accepts it (core/explain_v2.py, network prompt shared/llm/system_prompt_network.txt)
```

The verdict is always made by rules and calibrated models through the policy. Llama only explains, the same
design as the message checker (docs/ARCHITECTURE.md).

## Detectors

### Behaviour rules (`shared/network/net_rules.yaml`)

Each rule describes one device (the actor) doing something, in plain language. The thresholds are in the YAML.

| Rule | Fires when | Severity |
|---|---|---|
| `net.port_scan` | one device tries ≥20 different ports on one host in 60 s, mostly refused or unanswered | medium; critical at ≥100 ports |
| `net.host_sweep` | one device tries ≥20 hosts on one port (or pings them) in 60 s, mostly unanswered | medium |
| `net.syn_flood` | ≥300 half-open TCP connections to one service in 60 s (from one source or many) | critical |
| `net.brute_force` | ≥15 connections from one device to one login service (SSH, RDP, FTP, Telnet, SMB, databases, VNC...) in 60 s | medium; critical at ≥60 |
| `net.dns_tunnel` | many long or random-looking DNS names, or many unique subdomains, under one domain | medium |
| `net.dga` | many failed lookups (NXDOMAIN) of random-looking names: malware searching for its server | medium |
| `net.beaconing` | a device connects to the same outside server:port at a steady interval (low jitter) | low on web ports, medium otherwise |
| `net.arp_spoof` | one IP address claimed by two or more MAC addresses | critical |
| `net.backdoor_port` | data exchanged on a known backdoor / botnet port (4444, 1337, 5555, 6667, 31337, ...) | medium |
| `net.inbound_telnet` | ≥3 Telnet attempts from the internet to one LAN device (Mirai-style IoT attack) | medium |
| `net.cleartext_login` | a login sent without encryption (Telnet, FTP USER, HTTP basic auth) | low (shown, not counted) |
| `net.feed_ip` | a connection to or from an address on the offline IP blocklist | critical |

Only real connection attempts count (a TCP flow whose first packet is a bare SYN, or UDP/ICMP), and multicast /
broadcast discovery traffic never counts. Without these filters the flow splitting copied from CICFlowMeter
(a flow is closed at the first FIN) created fake "scans" from servers' FIN/ACK packets.

The independence groups in the policy stop two views of the same behaviour from being counted as two warnings:
`recon` = port scan + host sweep, `dns_abuse` = DNS tunnel + DGA, `ml` = all model signals.

**Offline threat feed.** `shared/network/ip_blocklist.txt` (5 addresses, 2026-12-23) is built by
`ml/network_model/build_ip_feed.py` from abuse.ch Feodo Tracker only (CC0). The Emerging Threats compromised-IP
list was removed on 2026-12-23 because it has no published licence (`docs/data_cards/threat_lists.md`); Feodo
Tracker itself has not been updated since March 2026, so this rule rarely fires on real traffic. It is
a file on the device: in an air-gapped network it can be updated by copying a new file across.

### Flow model (`ml/network_model/`)

- **Input**: the 46 flow features (`core/network/flows.FEATURES`). Preprocessing is inside the model: clamp,
  sign·log1p, standardise, plus a one-hot of 20 common destination ports.
- **Network**: MLP 67 → 128 → 64 → 8 classes (benign, dos, ddos, portscan, bruteforce, webattack, bot,
  infiltration). 17,480 parameters. `flow_v1.pte` (ExecuTorch, XNNPACK, fp32) is 77 KB.
- **Score**: `1 − softmax(logits / T)[benign]`, with temperature T fitted on validation data. Two thresholds set on
  validation benign flows: *flag* at a 1% false-positive rate and *high* at 0.1%.
- **Per device**: one `ml.flow` signal per device that has ≥3 *high* flows or ≥10 flagged flows (`net_rules.yaml`
  `ml`). A single odd flow (for example one long SSH session) never raises an alert on its own.
- **Same numbers everywhere**: numpy (Pi), PyTorch and ExecuTorch agree within a relative 1e-4 on the logits, with
  score differences below 1e-6 (`ml/network_model/export.py`). Kotlin's MLP agrees within 1e-4 on every test flow,
  and no flow changes band (JVM test).

**Dataset.** CIC-IDS2017 MachineLearningCSV (Sharafaldin et al., ICISSP 2018). The official UNB page asks for a
registration form, so the Hugging Face mirror `c01dsnap/CIC-IDS2017` is used at commit `4e9edfa7`.
`scripts/fetch_network_data.sh` downloads it and checks every file against `shared/network/cicids2017.SHA256SUMS`.
After removing exact duplicates there are 2,480,796 rows. Heartbleed (11 rows) is dropped.

**Results** (`ml/eval/results/flow_v1.json`, `python ml/network_model/train.py`):

| Split | Threshold | Benign false-positive rate | Attack recall | Notes |
|---|---|---|---|---|
| A: random 70/15/15 | flag | 1.00% | 99.92% | bot 89.8% |
| A: random 70/15/15 | high | 0.106% | 98.98% | bot 62.5%; ECE 0.0074 |
| B: train Mon–Thu, test unseen Friday | flag | 0.91% | 50.6% | DDoS 86.9%, port scan 0.6%, bot 0% |

So 99.92% does not carry over to new attacks: it is **50.6% on unseen attack days** and **0.6% on unseen port scans** (split B).

Split A is the usual random split. Split B is the honest one: Friday's attacks come from tools and days the model never
saw, and it misses almost all of Friday's port scans and botnet traffic. **This is why the model is not used on its
own.** The behaviour rules catch port scans, sweeps, floods and beaconing directly, and the policy lets the model add
evidence but never decide alone: ML alone gives at most SUSPICIOUS. Flow features from our extractor follow
CICFlowMeter's definitions but are not byte-identical (CICFlowMeter's handling of out-of-order packets and its
bulk / active-idle features are not reproduced), so some train/serve skew remains.

## Test captures and verdicts

`core/network/synth.py` builds deterministic captures. Each one has normal home traffic (phones browsing over HTTPS with
DNS, a TV announcing itself with SSDP/mDNS, a smart plug checking in with jitter, NTP, one long SSH session to a NAS,
a few mistyped lookups) with one attack mixed in. `tests/test_network.py` (62 checks) asserts which rules
must fire and the verdict for each:

| Capture | Verdict | Found by |
|---|---|---|
| benign_home (10 min of normal traffic) | SAFE_UNVERIFIED | nothing fires |
| port_scan | HIGH_RISK | port scan (296 ports → critical) |
| host_sweep | SUSPICIOUS | host sweep |
| syn_flood | HIGH_RISK | SYN flood (critical) |
| brute_force (40 SSH logins) | HIGH_RISK | brute force (medium) + flow model (bruteforce, high) |
| dns_tunnel | SUSPICIOUS | DNS tunnel |
| dga | SUSPICIOUS | DGA |
| beacon_backdoor | HIGH_RISK | beaconing + backdoor port 4444 |
| arp_spoof | HIGH_RISK | ARP spoofing (critical) |
| telnet_inbound | SUSPICIOUS | inbound Telnet to an IoT camera |
| ftp_cleartext | SAFE_UNVERIFIED | cleartext login listed as a low note only |
| demo (3 min home traffic + 4 attacks) | HIGH_RISK | port scan, brute force, DNS tunnel, ARP spoof |

These captures are synthetic, built to match the published behaviour of each attack. They test the detectors and
keep Python and Kotlin in step. They are **not** a measurement of real-world accuracy. That comes from the
CIC-IDS2017 numbers above, and from running the Sentinel on a real network.

## Llama explanations for network alerts

The network prompt (`shared/llm/system_prompt_network.txt`) gives Llama the verdict, the signal facts and the allowed
network actions. Llama writes a headline that must start with "This is very likely an attack" (HIGH_RISK) or
"This could be an attack" (SUSPICIOUS) and picks action ids. The shared validator rejects:

- numbers or IP addresses that are not in the facts;
- topics that are not in the facts (for example "OTP" or "scan" when no scan signal fired);
- action ids not allowed for the verdict;
- wording that contradicts the verdict.

When an answer is rejected, the fixed template is shown instead.

Measured on the PC CPU (Llama 3.2 1B 8da4w `.pte`, ExecuTorch 1.4, WSL x86_64), on 8 alerts from the synthetic
captures, about 16–19 s each (`ml/eval/results/net_llama_pc.json`). One answer was rejected for a number not in the
facts, and one for the topic "scan" on a host sweep. On the PC, Llama's network explanations **passed the validator 6 of 8 times**, on synthetic attack examples. Hand review found two of the six accepted answers wrong: one **called the victim the attacker** (distributed SYN flood), and one said "open ports" where most were refused. The validator cannot catch such mistakes.

Where Llama explains network alerts: on the phone, for a Network Guard warning when you tap "Explain in plain words" (not for data-use warnings or the demo); on a PC or Pi with `--llama`. The phone's capture-file check shows the fixed template only.

## Parity: phone = Pi

`android/app/src/test/java/Threat/EngineNetParityTest.kt` (JVM, runs in `gradlew :app:testDebugUnitTest`) reads the
12 test captures and Python's goldens (`ml/network_model/export_android.py`). It checks that Kotlin gives identical:

- flows (5-tuple, attempt / half-open / answered, all 46 features to 1e-9 relative);
- rule signals (id, severity, actor, target, count and the exact fact text);
- model logits (within 1e-4, with no band changes);
- alerts (device, verdict, signals, headline, actions) and the capture verdict;
- behaviour under failures (a broken model gives INCONCLUSIVE on benign traffic and HIGH_RISK still on a port scan)
  and on junk input (UNSUPPORTED_INPUT).

All 6 tests pass. `OnDeviceTest.networkModelAndDemoOnPhone` checks the real `flow_v1.pte` on the phone against PyTorch
and runs the demo capture. It is written and compiled, but has not been run yet because no phone was connected.

## Running it

```bash
# PC or Pi: check a capture (exit code 2 if anything is SUSPICIOUS or HIGH_RISK)
python sentinel/yuga_sentinel.py --pcap capture.pcap [--json report.json] [--llama]

# demo without root: stream a capture through the live pipeline, with the dashboard
python sentinel/yuga_sentinel.py --replay artifacts/android/net_demo.pcap --speed 0 --dashboard 127.0.0.1:8080 --hold

# Pi 5 live (root or CAP_NET_RAW), dashboard on the LAN, Llama explanations
sudo python sentinel/yuga_sentinel.py --iface wlan0 --dashboard 0.0.0.0:8080 --llama

# timing on synthetic captures
python sentinel/yuga_sentinel.py --benchmark
```

Alerts are written to `~/.yuga/alerts.jsonl` (`YUGA_STATE` changes the folder). The Llama model path is
`YUGA_LLAMA_PTE` (default `~/executorch/llama3_2_1b_8da4w_emb.pte`). Only Python 3.10+, numpy and PyYAML are needed on
the Pi, plus ExecuTorch's Python runtime for `--llama`.

**Where to put the Pi so it sees traffic.** On a switched network a device only sees its own traffic. The Pi needs
one of these:

1. **Access point / gateway**: run the Pi as the Wi-Fi hotspot for IoT devices (NetworkManager `nmcli device wifi
   hotspot`, or hostapd + dnsmasq) and monitor that interface. This is the best setup for watching IoT devices.
2. **Mirror port**: on a managed switch, mirror the router's port to the Pi's Ethernet port.
3. **Inline**: two Ethernet interfaces bridged (`br0`), Pi between router and switch.

The dashboard warns when it is bound to a LAN address. It is read-only and serves only its own page and JSON.

**Speed** (`--benchmark`, PC x86_64, Python 3.10): one analysis of a 10-second batch takes under 1 ms. A whole
10-minute capture (7,000–10,000 packets) takes 30–80 ms to analyse after parsing (parsing 90–175 ms). **The Pi 5 has
not been benchmarked yet.** Expect it to be a few times slower than this PC, which is still far below the 10 s
analysis interval.

## Hailo (AI HAT+)

Not used. Everything runs on the Arm CPU: the flow MLP is tiny (sub-millisecond per batch), so an accelerator would
not change the experience. If a Hailo AI HAT+ were added, the flow model would be compiled with the Hailo Dataflow
Compiler and run through **HailoRT**, as a separate pipeline from Llama. **Llama would still run on the CPU through
ExecuTorch.** This is not implemented, and no Hailo numbers are claimed.

## Limits

- **Encrypted traffic**: only headers, timing and DNS names are used. Attacks inside TLS (phishing pages, malware
  downloads) are invisible except for their connection patterns.
- **Generalisation**: the model misses unseen attack types (split B). The rules cover the common ones, but a slow
  scan (under 20 ports per minute) or a slow brute force stays under the thresholds.
- **Visibility**: the Pi sees only what reaches its interface (see placement above).
- **Not implemented**: per-device behaviour baselines for IoT (learning what is normal for each device), IPv6
  neighbour-discovery spoofing, DHCP spoofing, VPN / tunnel detection, and Llama explanations on the phone for
  capture-file results (Network Guard warnings do have them).
- **Synthetic tests**: the test captures are generated. Real-network false-positive rates for the rules have not been
  measured yet. Run the Sentinel for a few days on a real home network and look at `alerts.jsonl` before trusting
  the thresholds.

## Files

```
core/network/          packets.py, flows.py, rules.py, model.py, engine.py, synth.py
shared/network/        net_rules.yaml, ip_blocklist.txt, cicids2017.SHA256SUMS
ml/network_model/      model.py, train.py, export.py (pte + numpy weights), export_android.py, build_ip_feed.py
sentinel/              yuga_sentinel.py (Pi: live capture, replay, dashboard, Llama worker)
android/.../threat/net NetPackets.kt, NetFlows.kt, NetRules.kt, NetEngine.kt
android/.../ui         NetworkScreen.kt (Network tab)
tests/test_network.py  62 checks; android EngineNetParityTest (6 tests)
```
