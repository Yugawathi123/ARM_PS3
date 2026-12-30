<p align="center"><img src="docs/brand/expose_logo_200.png" width="140" alt="Expose logo: a shield with a hat-wearing scammer and a magnifying glass"></p>

<h1 align="center">Expose</h1>
<p align="center"><b>On-device scam message, fake-link and network-attack checker for Arm devices</b><br>
English · हिन्दी · தமிழ்<br>
Rules + char-CNNs + flow model + Llama 3.2 1B on ExecuTorch · no cloud</p>

Expose is an Android app that tells you whether an SMS or a link looks like a scam, and shows **why**. All of it
runs on the phone. It can also check new SMS by itself (optional, off by default) and warn you later if an app
contacts a site that a message warned about.

- rules and two small character-level neural networks (char-CNNs) decide the verdict in about 16 ms;
- Llama 3.2 1B, run through [ExecuTorch](https://pytorch.org/executorch/), can then write a plainer headline. A
  validator checks that headline against the evidence before it is shown.

Nothing you check leaves the phone, and the app never opens a connection of its own. The only network permission
is for the optional **Network Guard**, a DNS-only VPN that passes other apps' lookups on to your network's DNS server.

**Network Guard** ([docs/DNS_GUARD.md](docs/DNS_GUARD.md)). It is off by default. When on, it warns when an app on the
phone looks up:
- a known phishing site;
- a look-alike of a bank or brand;
- a machine-generated malware name (DGA model on ExecuTorch);

It also warns when the network itself redirects sites. A server contacted on a timer counts only together with
another sign. It sees only site names (DNS) and which app asked: no content,
no certificates, no uploads.

**Network intrusion detection** ([docs/NETWORK.md](docs/NETWORK.md)). The same engine design watches network
traffic:
- the phone's live Network Guard (above) is the main part;
- **Settings → Advanced tools** in the app checks a capture file (.pcap / .pcapng);
- **Expose Sentinel** for a Raspberry Pi 5 is optional, paused and **not tested on a real Pi**.

Behaviour rules catch port scans, sweeps, floods, password guessing, DNS tunnelling, malware beaconing, ARP spoofing
and IoT Telnet attacks. A flow model trained on CIC-IDS2017 adds evidence; the attack examples used to test this are synthetic.

Where Llama explains network alerts: on the phone, for a Network Guard warning when you tap "Explain in plain words" (not for data-use warnings or the demo); on a PC or Pi with `--llama`. The phone's capture-file check shows the fixed template only.
On the PC, Llama's network explanations **passed the validator 6 of 8 times**, on synthetic attack examples. Hand review found two of the six accepted answers wrong: one **called the victim the attacker** (distributed SYN flood), and one said "open ports" where most were refused.

Built for the Arm AI challenge (problem statement 3).

## Screenshots

<p align="center">
  <img src="docs/screenshots/home.png" width="200" alt="Home: shield, Check a message or link button, stats and today's tip">
  <img src="docs/screenshots/result.png" width="200" alt="Result: risk gauge pointing to High risk, and why">
  <img src="docs/screenshots/learn.png" width="200" alt="Learn: scam-type cards and the Spot the scam quiz">
  <img src="docs/screenshots/history.png" width="200" alt="History: checks grouped by day with verdict filters">
</p>
<p align="center"><sub>Home · Result (a fake SBI KYC message) · Learn · History. Taken on an OPPO CPH2553. The second
History entry is blurred because it is a real bank SMS.</sub></p>

## What it does

| | |
|---|---|
| **Verdicts** | Safe-looking · Suspicious · High risk · Inconclusive. Each is shown with an icon and a word, never by colour alone. |
| **Why** | The rule that matched is shaded in the message, the words the model reacted to are underlined, and tapping a marked part names the signal. |
| **Links** | A link is split into subdomain, name, ending and path. Swapped look-alike letters (`paypa1`) are circled. Links are never opened. |
| **What to do** | Action cards: don't click, block the sender, use the official site, call 1930, report on cybercrime.gov.in. |
| **Learn** | Cards on common Indian scams (UPI collect, KYC, parcel, digital arrest, fake job) and a swipe quiz, all offline. |
| **History** | Encrypted (SQLCipher), codes and numbers hidden, deleted after 30 days, can be turned off. |
| **Automatic SMS check** | Optional, off by default. Checks **new** SMS as they arrive and warns, showing the site name (not tappable), a short reason and a masked sender. Safe messages are not saved. Llama runs only when you tap "Explain". |
| **Message → network link** | The site from a warned message is remembered for 30 days (name, reason and time only). If the Network Guard later sees an app contact it, you get one warning. Shared sites such as link shorteners are skipped. |
| **Languages** | English, Hindi and Tamil screens and warnings. The Hindi and Tamil text is AI-written and **not yet checked by a native speaker**. Llama explanations are English only. |
| **Delete all my data** | One button in Settings removes history, remembered sites, Guard logs and settings. |
| **Network Guard** | Live: which app looked up a dangerous site, with the reasons, Block, and the app's settings. Optional data use per app. A simulation shows it without real malware. |
| **Capture file** | Pick a capture file: every device that attacked or behaved like an infected machine is listed with the reasons and what to do. The Pi Sentinel does the same live for a whole network. |
| **How you check** | Paste the text, share it to Expose, select it and choose "Check with Expose", or turn on the automatic check for new SMS. The app cannot read your old messages, WhatsApp or notifications. |

## Results (measured: see [docs/EVALUATION.md](docs/EVALUATION.md))

| | |
|---|---|
| Held-out messages | scam recall **97.5%**, benign false-alarm rate **0.41%**, 0 benign marked High risk (v2.1; was 98.75% / 0.54% before the everyday-message fix) |
| Golden suite (325 hand-written cases) | **325/325** pass; **0** benign cases marked High risk; everyday OTP, missed-call, bank and delivery messages stay Safe-looking |
| Disguised scams (look-alike letters, leetspeak) | 74/74 caught |
| Network: flow model (CIC-IDS2017) | random split: 99.9% attack recall at 1% false positives; **unseen Friday: 50.6%**, **unseen port scans: 0.6%** (the rules catch the port scans in the synthetic tests) |
| Network: test captures | 12/12 expected verdicts (11 attack types + normal traffic); phone (Kotlin) = Pi (Python) on every flow, signal and verdict |
| Phone and PC agree | **4818/4818** verdicts (OPPO CPH2553, MediaTek MT6833, 2x Cortex-A76 + 6x Cortex-A55) |
| Phone speed | verdict median **16 ms** after warm-up (0.9 s on the first check); Llama load 4.6 s; first token ~31 s |
| Limit (not met) | links: phishing recall 67% on the time-split URL test set, 1 benign link marked High risk |
| Hindi, Tamil and mixed-script scams (synthetic, 12 scams and 12 normal per language) | caught: Hinglish 12/12 (1 false alarm), Hindi 10/12 (0), Tanglish 7/12 (1), **Tamil 6/12** (0) |
| Automated tests on the phone (2026-12-30) | 57/57 pass (SMS, screens, accessibility, languages, Guard, models) |
| Not yet tested | a real incoming SMS, airplane mode on the phone, a capture of the app's traffic |
| Limit (network) | test captures are synthetic; the Pi 5 has not been benchmarked yet and real-network false-alarm rates are unmeasured |
| Limit (Llama) | Llama explanations take 66–97 s on this phone; 1 of 5 passed the validator in the benchmark (the others fall back to fixed wording) |

## Size on the phone

About **35 MB** for the app, plus an **optional 0.8 GB** Llama model for AI explanations (measured: test build 30 MB,
small models and records about 3 MB, Llama and tokenizer 805 MB). Without the model, detection and warnings work the
same and use fixed explanations.

## Repository layout

```
core/        Python reference engine: normaliser, rules, URL parser, policy, explanation validator; core/network = NIDS
sentinel/    Raspberry Pi 5 Sentinel: live capture, replay, LAN dashboard, Llama explanations
shared/      Data shared by Python and Android: rules (YAML), brands, allowlists, golden cases, Learn content
ml/          Datasets, training, calibration, export to ExecuTorch (.pte), evaluation and benchmark results
android/     The Kotlin app (Jetpack Compose); threat/v2 = engine port, threat/net = network checker, yuga/app = app and UI
scripts/     One-command setup, build, asset copy, Llama push, phone benchmark
tests/       Python tests (rules, URL normaliser, policy, validator, golden suite)
docs/        Brief, architecture, evaluation report, progress log, handoff notes
archive/     Earlier code kept for reference (not built)
```

## Build and run

You need:
- Python 3.10;
- Android Studio (its JDK and Gradle);
- an Arm64 Android phone with USB debugging;
- on Windows, WSL for the shell scripts.

```bash
scripts/setup_env.sh                      # Python environment
SKIP_TRAIN=1 scripts/build_all.sh         # build data, export the current models, copy assets, run tests
scripts/copy_assets_to_android.sh         # (re)copy model, rule and Learn files into the app
cd android && ./gradlew :app:testDebugUnitTest :app:assembleDebug     # gradlew.bat on Windows
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

**Llama (optional).** The model is not in this repository. Llama 3.2 is under Meta's licence: download it from
Meta / Hugging Face yourself, export it with ExecuTorch, then push it to the phone with `scripts/push_llama.sh`.
Without it, Expose uses its fixed explanations.

**Tests:**
- Python: `python tests/run_golden_v2.py`, `tests/test_rules.py`, `tests/test_policy.py`, `tests/test_explain_v2.py`,
  `tests/test_url_normalize.py`, `tests/test_network.py`.
- Network on a PC or Pi: `python sentinel/yuga_sentinel.py --pcap capture.pcap`, or the demo with a dashboard:
  `python sentinel/yuga_sentinel.py --replay artifacts/android/net_demo.pcap --speed 0 --dashboard 127.0.0.1:8080 --hold`.
- Phone: `adb shell am instrument -w -e class yuga.app.OnDeviceTest in.yuga.threatassistant.test/androidx.test.runner.AndroidJUnitRunner`.
- Speed benchmark: `scripts/phone_benchmark.sh`.

GitHub Actions runs the Python tests and the golden suite on every push.

## Privacy

- SMS: only if you turn on "Check new SMS automatically" (`RECEIVE_SMS`, new messages only; details in [docs/PRIVACY.md](docs/PRIVACY.md)). No `READ_SMS`, notification-listener, accessibility, contacts, location or app-scanning permission.
- INTERNET is used only by the Network Guard to pass other apps' DNS lookups on; Expose itself never connects anywhere
  (no analytics, no downloads; `scripts/check_no_own_connections.sh` enforces this in the build).
- The Guard is off by default, sees only site names, and keeps an encrypted log of names for 30 days.
- Checks run only on text you paste, share or select, or a capture file you pick (read once, not kept).
- Links are never opened to check them.
- History is encrypted, masked, kept 30 days and can be switched off.

## More

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the engine, the policy and the Llama validator fit together.
- [docs/EVALUATION.md](docs/EVALUATION.md): every number, with how to reproduce it.
- [docs/TECHNICAL_REPORT.md](docs/TECHNICAL_REPORT.md): the whole system in one report; [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md): demo video script.
- [docs/DNS_GUARD.md](docs/DNS_GUARD.md): the Network Guard on the phone (DNS-only VPN, detectors, tests).
- [docs/NETWORK.md](docs/NETWORK.md): network intrusion detection from capture files and the Pi Sentinel (paused).
- [docs/PROGRESS.md](docs/PROGRESS.md): what was built in each phase and why.
