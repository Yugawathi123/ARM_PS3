# YUGA — Phase N1: Network threat detection on the phone (no Raspberry Pi)

You are continuing work on **YUGA** in `~/ARM-Cybersecurity-Assistant`. Read `YUGA_CLAUDE_CODE_PROMPT.md`,
`docs/PROGRESS.md` and the architecture docx first. All its working rules still apply: plan first, stop at every
CHECKPOINT, never fabricate data or metrics, never send user data off the phone, ask before deleting anything.

---

## 0. Why this phase exists
The problem statement requires: **"Monitoring and classifying network traffic for anomalies and intrusions."**
The SMS + links app does not cover it yet. The Raspberry Pi 5 is postponed, so this phase does it **on the Android
phone alone, without root**, and uses Llama (ExecuTorch) to explain the network alerts in plain language.

Be honest in the app, the docs and the report about what a phone can and cannot see:
- It sees **only this phone's own traffic**, not other devices on the Wi-Fi (that stays the Pi's job later).
- Most traffic is **encrypted (HTTPS)**, so we analyse metadata only: domains, IPs, ports, sizes, timing, which app.
  **No TLS interception, no installing CA certificates, no reading content.**
- Inbound "intrusions" into a phone behind a home router/NAT are rare. On a phone, the realistic network threats are
  **outbound**: malware calling home (C2 / beaconing), apps contacting known-malicious or random-looking (DGA) domains,
  silent data uploads, DNS hijacking on unsafe Wi-Fi.

---

## 1. Rules this phase replaces in `YUGA_CLAUDE_CODE_PROMPT.md`
| Old rule | New rule |
|---|---|
| "Network intrusion … OUT of scope" | In scope, phone-only. Pi, IoT and App Risk scanning stay out. |
| Phase 6: "no background services" | Allowed: **one** `VpnService` running as a foreground service with a visible notification, only while the user has switched "Network Guard" ON. No other background services. |
| Phase 6 / acceptance: "no INTERNET permission" | `INTERNET` is allowed **only so the VPN can forward the phone's own traffic**. The app itself must never open a connection of its own (no analytics, no feed updates, no Llama calls online). |
| — | New special access: **Usage access** (`PACKAGE_USAGE_STATS`), optional, asked with a clear explanation, for per-app data-usage checks. |

Still forbidden: SMS permissions, notification listener, app scanning (`QUERY_ALL_PACKAGES`), Accessibility service,
root, CA certificate installation, any cloud API.

**How "nothing leaves the phone" still holds** (enforce and test it):
1. Every socket the app creates is either the VPN's protected forwarding socket (`VpnService.protect()`) carrying the
   user's own packets to their original destination, or nothing. Add a unit/instrumented test and a code-search CI
   check that fails on any HTTP client, analytics SDK or hard-coded URL outside the forwarding code.
2. Threat lists and models are **bundled in the APK** at build time; no runtime downloads.
3. All logs stay in the encrypted local DB (SQLCipher), with domains only (no full URLs, no payloads), 30-day retention.
4. Write this as a short "Privacy" section in Settings and in `docs/ARCHITECTURE.md`.

---

## 2. Design: three levels, built in this order
Build Level 1 and 2 fully. Level 3 is a stretch goal; do it only after CHECKPOINT N3 and only if I approve.

### Level 1 — Per-app data-usage anomalies (no VPN)
- `NetworkStatsManager` (needs Usage access) → bytes sent/received per app per hour, Wi-Fi vs mobile.
- Learn each app's own baseline on the phone (rolling median + MAD, robust z-score; minimum 7 days before alerting,
  show "learning" until then).
- Signals: large upload spike, heavy background upload at night, an app that never used the network suddenly does.
- No labelled dataset exists for this: evaluate by **injecting synthetic anomalies** into recorded usage series and
  report detection rate and false alarms per week. Label them clearly as synthetic.

### Level 2 — DNS monitor via a local "DNS-only" VPN (main deliverable)
- `VpnService` that routes **only a virtual DNS server address** (IPv4 and IPv6) into the TUN interface, the same
  technique as the open-source DNS66. All other traffic bypasses the VPN, so a bug cannot break the phone's
  internet. Forward each DNS query over a protected UDP socket to the network's real resolver and pass the answer back.
- Attribute each query to an app with `ConnectivityManager.getConnectionOwnerUid()` (API 29+); if it fails,
  record "unknown app", never guess.
- Detectors on each domain (reuse the URL pipeline's normaliser and eTLD+1 code; do not duplicate it):
  1. **Known-bad lookup:** offline Bloom filter built from public malware/C2/phishing domain lists (e.g. URLhaus,
     ThreatFox, OpenPhish domains). **Check each list's current licence and terms of use before using it, record it
     in the data card, and stop and ask me if a list needs an account or API key.** Save dated copies in `ml/data/raw/`.
  2. **DGA model:** small char-level CNN that scores random-looking domains (e.g. `xkq7v2lmz9p.top`).
     Benign = Tranco top domains (registered domains + real subdomains). DGA = domains produced by open-source
     re-implementations of real malware DGAs, labelled `synthetic=true`; keep whole DGA families out of training
     and test on them only, to measure generalisation. Calibrate; pick the threshold for ≤ 1% FPR on benign.
     Export to `.pte` and run the parity test like the other models.
  3. **Brand look-alike** domains: reuse the existing brand matcher.
  4. **Beaconing:** same app → same domain at near-regular intervals (low jitter, many repeats) over hours.
     Allowlist normal heartbeats (push services, time sync, OS connectivity checks) via a reviewed list.
  5. **DNS hijack / unsafe Wi-Fi check:** answers for well-known domains resolving to private/bogon IPs, resolver
     changed on the same network, open (no-password) Wi-Fi. Report as Suspicious, never High Risk alone.
- Respect Android limits and tell the user: apps using their own DNS-over-HTTPS (e.g. some browsers) and the
  system's Private DNS setting can bypass this monitor. Detect when Private DNS is on and show a notice.

### Level 3 — Flow-level anomaly model (stretch, needs approval)
- Full-traffic VPN with a userspace TCP/IP stack (e.g. a maintained tun2socks library; check licence) to build flow
  records (duration, packet/byte counts, inter-arrival stats, ports, direction) per app.
- Model: supervised flow classifier trained on **CIC-AndMal2017** (Android malware traffic) using only features the
  phone can compute, plus an unsupervised per-device baseline (Isolation Forest or small autoencoder).
  CICIDS2017 / UNSW-NB15 / NSL-KDD may be used for a cross-dataset table in the report, but state clearly that they
  are server/enterprise traffic and do not match phone traffic.
- Big risks: battery use, latency, breaking connections, conflicts with the user's real VPN. Must be OFF by default.

---

## 3. Verdicts, policy, Llama, UI
- Each network event becomes the same evidence schema v2 used for SMS/links (`source_type = network_dns` /
  `network_usage` / `network_flow`; add to the schema with a version bump and tests).
- Policy precedence (add to `shared/policy/policy.yaml`): known-bad domain → **High Risk**; DGA score high **and**
  (beaconing or new domain for that app) → **High Risk**; any single medium signal → **Suspicious**; detector error →
  **Inconclusive**; else nothing is shown (do not spam "safe" events).
- Alert fatigue: group repeated alerts per app+domain, at most one notification per app per hour, quiet hours respected.
- Llama job A/B (existing validator, same rules): input = signal cards only (app name, domain, which signal fired);
  output = plain-language explanation + action IDs. New actions in the Action Catalog: turn off Wi-Fi / forget this
  network, uninstall or restrict the app (opens its system settings page), block this domain (in YUGA's DNS VPN),
  switch to mobile data, report to cybercrime.gov.in / 1930.
- UI: a new **Network** tab: Network Guard ON/OFF switch, status (learning / protecting / paused), per-app list with
  data usage and domains contacted, alert cards using the existing verdict colours + icons, "Why this alert" with the
  validated Llama text, and the Privacy and limitations notice.

---

## 4. Demo and testing (no fake results)
- **Replay mode** (clearly labelled "Simulation" in the UI): feed a recorded DNS log or CIC-AndMal2017 sample through
  the same pipeline, so the demo video can show alerts without real malware on the phone.
- **Safe live test:** add a test-only domain to a debug build's blocklist and open it in the browser; the alert must
  appear. Never install real malware.
- Tests: unit tests for every detector (positive and negative), golden cases for network events (≥ 100, ≥ 60 benign),
  an instrumented test that internet still works with the VPN on, and a test that the app makes no own connections.
- Measure on my phone and put in `docs/EVALUATION.md` (placeholders until measured): battery use per hour with Guard
  ON vs OFF, added DNS latency (target < 10 ms median), RAM, alerts per day on normal use (target ≤ 1 false alarm/day).

---

## 5. Phases and checkpoints
- **N0 Plan:** read the repo and current app; list what exists, the exact manifest/permission changes, the new packages
  (`network/vpn`, `network/dns`, `network/usage`, `detect/dga`, `detect/beacon`, `ui/network`), and the risks.
  **CHECKPOINT N0:** wait for my OK.
- **N1 Data:** blocklists + DGA dataset with data card (sources, dates, licences, counts). **CHECKPOINT N1.**
- **N2 Models:** DGA model trained, calibrated, exported, parity test passing. **CHECKPOINT N2:** metrics + confusion matrix.
- **N3 App:** Level 1 + Level 2 + policy + Llama explanations + Network tab + replay mode. **CHECKPOINT N3:** APK +
  test checklist for my phone, including "internet still works" and airplane-mode checks of the SMS/links features.
- **N4 Evaluation:** measured numbers, limitations section, update `docs/TECHNICAL_REPORT.md`, `docs/DEMO_SCRIPT.md`
  (add a 60-second network scene) and `docs/PROGRESS.md`.
- Work on a new branch `network-on-phone`, one commit per phase. SMS/links tests must still pass 100%.

## 6. Acceptance criteria
- [ ] Network Guard ON/OFF works; with it OFF the app behaves exactly as before.
- [ ] Internet keeps working with Guard ON; turning it off or crashing never leaves the phone offline.
- [ ] Known-bad and DGA domains are detected and attributed to the right app; explanations come from on-device Llama.
- [ ] DGA model: report precision/recall/FPR on held-out DGA families; benign FPR ≤ 1%.
- [ ] Zero connections made by the app itself (test passes); no SMS/notification/accessibility/app-list permissions.
- [ ] Battery, latency and false-alarm numbers measured on a real phone (or marked TODO, never guessed).
- [ ] Docs state clearly: phone-only coverage, encrypted traffic not inspected, Pi network sensor planned for later.

**Start with N0 only.**
