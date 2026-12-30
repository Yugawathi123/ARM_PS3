# Expose: technical report

On-device scam-message, fake-link and network-threat checker for Android on Arm. Rules, char-CNNs and a flow model
decide; Llama 3.2 1B on ExecuTorch only explains. Everything runs on the phone.

Every number here comes from [EVALUATION.md](EVALUATION.md) (generated from `ml/eval/results/`). Numbers that need
a real phone and were not measured are marked TODO.

## 1. What it does

| Part | Input | Output |
|---|---|---|
| Message / link check | text the user pastes, shares or selects | Safe-looking · Suspicious · High risk · Inconclusive, with the reasons, the words that mattered and what to do |
| Network Guard (live, optional, off by default) | names of sites the phone's apps look up (DNS only) | alerts per app: known phishing site, brand look-alike, machine-generated malware name, timed check-ins, redirected or unsafe network |
| Automatic SMS check (optional, off by default) | new SMS only (`RECEIVE_SMS`) | a warning with the site name, reason and masked sender; safe messages are not saved |
| Message → Guard link | site names from warned messages (30 days) | one warning when an app later contacts that site |
| Capture-file check | a .pcap/.pcapng the user picks | attacks and infected devices in that capture (scans, floods, password guessing, tunnelling, beaconing, ARP spoofing) |

## 2. Design rules

1. **Verdicts are deterministic.** Rules and calibrated models produce signals, and a table-driven policy
   (`shared/policy/policy.yaml`) turns signals into a verdict. A model score alone never gives High risk.
2. **Llama explains, never decides.** It sees only the verdict and the signal facts. A validator rejects any answer
   with wrong JSON, invented names or numbers, claims not in the facts, wording that contradicts the verdict, or actions
   outside a vetted catalog. Rejected answers fall back to the template explanation.
3. **One reference, one port.** Python (`core/`) is the reference, and the Kotlin port (`android/.../threat/`) must
   match it exactly. JVM tests compare every golden case. Phone tests compare the ExecuTorch `.pte` outputs with
   PyTorch.
4. **Least privilege, nothing leaves the phone.**
   - Messages come from paste, share, selection or, only if turned on, new SMS (`RECEIVE_SMS`). No notification-listener, accessibility, contacts,
     location or app-list permission.
   - The Guard adds INTERNET plus one foreground VpnService that routes only DNS. The app itself never opens a
     connection, and a build check enforces it.
   - Lists and models are bundled at build time; there are no downloads.

## 3. Message and link engine

- **Rules** (`shared/rules/`): 22 message rules for Indian scam patterns (UPI collect, KYC, parcel, digital arrest,
  OTP sharing, fake debit callbacks). Everyday recognisers (OTP, missed call, bank debit, service notices) keep
  routine messages quiet. 16 URL checks: brand look-alikes, confusable letters, risky endings, shorteners, IP hosts.
- **Models**: two char-CNNs (message, URL), temperature-calibrated, exported to ExecuTorch `.pte` (XNNPACK). They
  return a score and a per-character attribution, used for the underlines in the UI.
- **Offline phishing list**: a Bloom filter built from Phishing.Database (MIT), 64,424 keys, 270 KB.
- **Results** (held-out data):

  | Set | Caught | Benign non-safe | Benign High risk |
  |---|---|---|---|
  | Messages, real test split | 97.50% | 0.41% | 0 |
  | URLs, time split (reported after the training cutoff, no feed) | 69.57% | 0.27% | 0 |
  | Golden suite (325 hand-written Indian cases) | 325/325 pass | | 0 |

  URL recall is the honest weak spot of a lexical, offline check.
- **Speed** on the phone (warm): median 15.8 ms per message, 16.3 ms per link (rules + models + policy).

## 4. Llama explanation layer

- Llama 3.2 1B (ExecuTorch, 8-bit activations / 4-bit weights "8da4w", 0.8 GB, pushed to the phone separately), loaded on first use and freed under memory pressure.
- It writes a headline that starts with a fixed opening for the verdict, then picks actions from the catalog.
- The validator is the same in Python and Kotlin (parity on every fixture, including real Llama answers).
- On the phone, a validated answer appeared within the time budget in 1 of 5 benchmark cases; the others kept the
  template. Llama is optional, and the template explanation is always complete.
- The DNS Guard uses the same model and validator with its own prompt and catalog (`llm_config_dns.json`).

## 5. Network Guard (DNS on the phone)

Details: [DNS_GUARD.md](DNS_GUARD.md).

- **Capture.** A VpnService routes only a virtual DNS address, so only DNS enters the tunnel.
  - Each lookup is forwarded over a protected socket, bound to the real network, to that network's own DNS server.
  - The answer goes back to the app first; the check runs afterwards.
  - The app is identified with `getConnectionOwnerUid` (Android 10+).
  - Blocking answers NXDOMAIN.
- **Detectors** (identical in Python and Kotlin):
  - known-bad list;
  - DGA char-CNN on the registrable domain;
  - brand look-alike (the link checker's matcher);
  - beaconing (never alerts alone; regular intervals, at least 8 lookups over at least 30 minutes, CV ≤ 0.15);
  - DNS hijack (an allowlisted name answered with a local address);
  - resolver change (never alerts alone);
  - open Wi-Fi.
- **Policy.**
  - High risk: known-bad, or DGA high + (new for the app or beaconing).
  - Suspicious: brand look-alike, hijack, open Wi-Fi or DGA high; a DGA flag only together with another sign. A timer
    or a resolver change alone raises nothing.
  - Network problems are filed under "This network".
- **DGA model** (held-out families):
  - flag threshold: 67.9% recall at 0.92% benign FPR (target ≤ 1%; first threshold gave 68.3% at 1.03%; the new one was
    chosen on validation data only, after the test result was known);
  - high threshold: 57.0% at 0.10%.
  - Word-list DGAs are missed.
- **Storage.** SQLCipher, names only, 30 days. Alerts are grouped per app and domain, with at most one notification
  per app per hour and quiet hours.
- **Level 1.** Optional per-app data use from NetworkStatsManager. After 7 days of learning, a day far above the app's
  median raises a Suspicious alert. Tested on synthetic series only; real false-alarm rate TODO.
- **Simulation.** A synthetic one-hour log with planted problems, replayed through the real detectors. The debug
  build adds a test name that always alerts, so no real malware is ever needed.
- **Tests.**
  - DNS golden suite 132/132 (79 benign, none shown; 41 of 44 malicious caught, 3 missed by design).
  - Kotlin = Python event by event.
  - Emulator end-to-end: internet works through the Guard, the test name raises High risk for the right app,
    blocking works, and stop is clean.
  - `dga_v1.pte` = PyTorch (9.5e-6).
- **Phone (OPPO CPH2553, Android 15):** OnDeviceTest 9/9 and GuardVpnTest passed on 2026-12-26. Measured 2026-12-24: Added DNS latency:
  none measurable with DNS-over-TLS (105 ms on vs 112 ms off; the first plain-UDP forwarder was +53 ms); 130 MB PSS; idle CPU 0%. Battery and alerts per day: **TODO** (need a day of normal use).

## 6. Capture-file check

- Parses pcap/pcapng and builds CICFlowMeter-style flows.
- 12 behaviour rules, plus a flow MLP trained on CIC-IDS2017.
- The model's 99.92% attack recall is on a random split. It is **50.6% on unseen attack days** and **0.6% on unseen port scans**.
- The attack examples used to test the capture check are synthetic.
- On the PC, Llama's network explanations **passed the validator 6 of 8 times**, on synthetic attack examples. Hand review found two of the six accepted answers wrong: one **called the victim the attacker** (distributed SYN flood), and one said "open ports" where most were refused.
- Where Llama explains network alerts: on the phone, for a Network Guard warning when you tap "Explain in plain words" (not for data-use warnings or the demo); on a PC or Pi with `--llama`. The phone's capture-file check shows the fixed template only.
- CIC-IDS2017 is office-network traffic, not phone traffic. So this model is used only for capture files, never for
  the Guard's live alerts.
- The same engine is meant for a Raspberry Pi 5 ("Sentinel": optional, paused, **not tested on a real Pi**). Details: [NETWORK.md](NETWORK.md).

## 7. Data and licences

| Data | Use | Licence |
|---|---|---|
| Phishing.Database | shipped phishing Bloom filter, DGA benign cleaning | MIT (notice in the app) |
| Majestic Million | link allowlist, DGA benign names | CC BY 3.0 (attribution in the app) |
| Feodo Tracker | capture-file IP list | CC0 |
| DGA generators (baderj, GPL-2.0) | run at build time to make training names; code not shipped | output only |
| UCI SMS, Mishra–Soni, PhishTank, PhiUSIIL | training / test of the message and URL models | see docs/data_cards |
| CIC-IDS2017 | capture-file flow model | research dataset |

OpenPhish was removed: its terms do not allow redistribution. Data cards: `docs/data_cards/`.

## 8. Privacy and security

- **Network:** no connection of Expose's own (`scripts/check_no_own_connections.sh`, `NoOwnConnectionsTest`). No
  analytics, no updates, no online model.
- **Guard:** sees only DNS names and the asking app, with no TLS interception and no certificates. Off by default.
  If Expose stops or crashes, Android removes the VPN, and internet works as before.
- **Storage:** history and Guard log are encrypted (SQLCipher, key wrapped by the Android Keystore), masked
  (history), and deleted after 30 days.
- **Backup:** cloud backup and device transfer are disabled.

- **SMS:** off by default; no `READ_SMS`; message text and full phone numbers are not saved ([PRIVACY.md](PRIVACY.md)).
- **Languages:** English, Hindi and Tamil. The Hindi and Tamil text is AI-written and not checked by a native speaker;
  Llama is used in English only. On synthetic messages the detector caught Hinglish 12/12 (1 false alarm in 12 normal),
  Hindi 10/12 (0), Tanglish 7/12 (1) and Tamil 6/12 (0); the models were not retrained.

## 9. Limitations

- **SMS:** not yet tried with a real incoming message; force-stopped apps receive no SMS; RCS chats are not checked.

- **Messages:** the message test data is old UK/Singapore SMS. Indian performance is covered only by the
  hand-written golden suite, plus a few real messages.
- **Links:** URL recall is about 70%, because the check is offline and lexical.
- **Guard coverage:**
  - this phone only;
  - encrypted traffic is not inspected;
  - apps with their own encrypted DNS, or a Private DNS hostname, are not seen.
- **Guard detection:**
  - lists only know reported sites;
  - word-list DGAs are missed;
  - the DGA flag FPR (0.92%) is measured on benign site lists, not on this phone's lookups.
- **Llama:** often too slow on a mid-range phone to finish within the budget.
- **Not measured yet:** Guard battery and false alarms per day on a real phone (latency and memory were measured; see above).
- **Planned:** a Pi network sensor for the whole home network.

## 10. Reproduce

```
bash scripts/setup_env.sh            # Python env
bash scripts/build_all.sh            # data, models, exports
.venv/bin/python tests/run_golden_v2.py && .venv/bin/python tests/run_dns_golden.py
bash scripts/copy_assets_to_android.sh
cd android && gradlew.bat :app:testDebugUnitTest :app:assembleRelease
adb shell am instrument -w -e class yuga.app.OnDeviceTest in.yuga.threatassistant.test/androidx.test.runner.AndroidJUnitRunner
```
