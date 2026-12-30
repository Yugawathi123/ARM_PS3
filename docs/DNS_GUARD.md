# DNS Guard (network monitoring on the phone)

Status: N2 (DGA model) and N3 (the Guard in the app) done; tested end to end on the Android emulator and on a real phone (2026-12-24). N4 (phone
measurements: battery, latency, memory, alerts per day) needs a real phone: see "Measurements" below.

<p align="center">
  <img src="screenshots/guard_on_emulator.png" width="200" alt="Network Guard on, with three alerts and the apps list">
  <img src="screenshots/guard_alert_emulator.png" width="200" alt="One alert: High risk, why, what to do">
  <img src="screenshots/guard_simulation_emulator.png" width="200" alt="Simulation: six planted problems found">
</p>
<p align="center"><sub>Android 17 emulator (API 37). The "ADB shell" alerts come from the test lookups made over adb;
"This network" is the emulator's Wi-Fi, which has no password.</sub></p>

## How it works

```
 app on the phone ──DNS query──▶ tun (VPN routes ONLY 10.111.222.2 and fd00:7975:6761::2)
                                   │
                      DnsVpnService│ parse IP/UDP/DNS name (threat/dns/DnsPacket.kt)
                                   │ blocked by the user?  ── yes ─▶ NXDOMAIN
                                   ▼
            protected UDP socket, bound to the real network ──▶ that network's own DNS server
                                   │ answer
                                   ▼
            reply to the app at once │ then, on one background thread:
                                   ▼
   getConnectionOwnerUid ─▶ app name    DnsGuard.process (threat/dns/DnsGuard.kt = core/network/dns_guard.py)
   (Android 10+; else "Unknown app")    known-bad list · DGA model · brand look-alike · beaconing · hijack ·
                                        resolver change · open Wi-Fi  ──▶ dns_policy (shared/policy/policy.yaml)
                                                                       ──▶ alert, notification, encrypted log
```

- **Only DNS enters the tunnel.** The VPN routes only its own virtual DNS address, so all other traffic goes
  straight to the network as before. Expose never sees page content, and there is no TLS interception and no
  certificate.
- **The app opens no connection of its own.** Expose is excluded from its own tunnel. The only sockets are the
  protected UDP sockets that carry other apps' lookups to the network's DNS server. `scripts/check_no_own_connections.sh`
  and `NoOwnConnectionsTest` fail the build if any other networking code appears.
- **The Guard is off by default.** The Network tab switch starts it (Android asks for VPN consent the first time). If it
  was on, it starts again when the app opens. "Turn off" in the notification or the switch stops it; the tunnel
  closes within about a second.
- **Detection never slows a lookup.** The answer goes back to the app first, and checking runs afterwards.
- **App attribution.** `ConnectivityManager.getConnectionOwnerUid` (Android 10+) gives the uid, shown by its label.
  Launcher apps only are visible (no QUERY_ALL_PACKAGES). System uids get fixed names ("Android system",
  "ADB shell"), and without attribution the app is "Unknown app".
- **Network problems are filed under "This network"**, not under an app: open Wi-Fi, a changed DNS server, sites
  redirected to a local address.
- **Private DNS.** If Private DNS is set to a hostname, Android sends lookups encrypted to that server and the Guard
  cannot see them. The Network tab says so and links to the setting.

### Verdicts (`dns_policy` in shared/policy/policy.yaml)

| Row | When | Verdict |
|---|---|---|
| known_bad | name on the bundled phishing list (Phishing.Database, host keys only) | HIGH_RISK |
| dga_high_new_or_beacon | DGA score ≥ high threshold AND (first time for this app OR beaconing) | HIGH_RISK |
| one_medium | brand look-alike, hijack, open Wi-Fi or DGA high; a DGA *flag* only with one of these or with beaconing. Beaconing and a resolver change never count alone | SUSPICIOUS |
| detector_error | a detector failed and nothing else fired | INCONCLUSIVE (not shown) |
| nothing_found | | SAFE_UNVERIFIED (never shown) |

A DGA flag alone is not shown. At the 1% false-positive rate of the flag threshold, a phone that looks up a few
hundred unknown names a day would get several false alarms a day. It is kept in the evidence.

Repeats are grouped per app and domain, with at most one notification per app per hour, silent during quiet hours
(22:00–07:00, on by default). Beaconing fires once per app and domain every 6 hours, and open Wi-Fi once a day per
network.

### Alerts, "Why this alert", actions
- Each alert shows the verdict, the facts behind it, and the actions from `dns_actions` in
  `shared/llm/action_catalog.yaml`: block the domain, open the app's settings, don't enter details, leave the Wi-Fi,
  report to 1930.
- "Explain in plain words" runs the same on-device Llama with the DNS prompt (`llm_config_dns.json`) and the same
  validator. Llama sees only the verdict and the facts, and the template stays if validation fails. It is not offered for
  data-use warnings or the demo. The Pi 5 Sentinel is paused and **not tested on a real Pi**.
- "Block" makes the Guard answer NXDOMAIN for that domain and its subdomains.

### What is stored (SQLCipher `dnsguard.db`, Keystore-wrapped key, deleted after 30 days)
- per day, per app: looked-up registrable domains and a count;
- alerts: app, domain, name, verdict, signal facts;
- blocked domains.

Not stored: IP traffic, content, URLs (DNS has none), answer addresses. "Clear the Guard log" deletes lookups and
alerts.

### Data use per app (Level 1, optional)
- With Usage access, the tab lists today's data use per app from `NetworkStatsManager` (byte counts only).
- "More than usual": over 50 MB, over 3x the app's median day of the previous 7, and over that median by 5 x 1.4826 x
  MAD. Nothing counts during the first 7 days after Usage access is allowed (the tab shows "Learning").
- Then it raises one Suspicious alert per app per day (checked every 15 minutes while the Guard is on). Never High risk.
- Tested only on **synthetic** series (GuardLogicTest); no real or labelled usage data, so its false-alarm rate on a
  real phone is TODO. Updates, backups and video can trigger it.

### Network tab

- Status: Protecting, Learning (data-use baseline) or Paused (Guard off, or Private DNS set to a server).
- Main page: status card, today's warnings (3, High risk first), the 3 busiest apps, and "How Guard works and its limits".
  Quiet hours, data use, blocked sites, clearing the log, the demo and the capture check are under Settings.
- Tap an app under "App activity" to see the sites it looked up, each marked Normal, Suspicious or High risk.
- An app Android does not let Expose name is shown as "Unknown app 1", "Unknown app 2" (one stable number per uid; rows with
  the same name are merged; a lookup with no uid stays "Unknown app"). Launcher apps are visible through `<queries>`; no
  QUERY_ALL_PACKAGES).

### Simulation
- Settings → Demo → "Try a simulation" replays `dns_replay.json` through a fresh Guard on the phone: one hour of synthetic lookups by
  ordinary apps, with 5 problems that alert and one timer-only app that is deliberately silent (a known phishing name in Chrome, a bank look-alike from WhatsApp, a made-up
  flashlight app with 3 DGA names and a 2-minute check-in).
- Nothing is saved or notified. Made by `ml/network_model/make_dns_replay.py`.
- The debug build also knows `guard-test.yuga.invalid`, which always gives a HIGH_RISK alert.

## Warnings linked to messages
When a message is warned about (automatic SMS check, or pasted or shared text), only its site name, reason and time are
kept, encrypted, for 30 days. Link shorteners, large hosting sites and very popular sites are skipped. If the Guard
later sees an app look that name up, it raises one alert per name: app, time, the original reason and safe actions. It
says "contacted", not "opened": a link preview can cause a lookup. Tested with injected events (`SmsTest`), not yet with
a real SMS followed by real browsing.

## Tests (N3)

| Test | What it checks | Result |
|---|---|---|
| `tests/run_dns_golden.py` (Python) | 122 cases: 72 benign app lookups (must never be shown), 41 malicious, 9 edge (ignored names, detector failures, repeat limits); every event validated against evidence schema 2.1.0 | 122/122 |
| `EngineDnsParityTest` (JVM) | Kotlin DnsGuard = Python on every event of every golden case (verdict, rule, signals, facts, detectors, headline, actions); DNS Llama prompts and validator = Python | 3/3 |
| `DnsPacketTest` (JVM) | DNS/IP/UDP parsing, IPv4/IPv6 checksums, NXDOMAIN replies, compression loops | 5/5 |
| `NoOwnConnectionsTest` (JVM) | no networking code outside the forwarder; every socket protected; only allowed permissions | 2/2 |
| `GuardVpnTest` (emulator) | VPN up; internet works through it; test name → HIGH_RISK attributed to uid 2000; blocked name gets no address; only the shell and "This network" have alerts; clean stop, tunnel removed, internet still works | passed (API 37 emulator, 2026-12-24) |
| `OnDeviceTest` (emulator) | `dga_v1.pte` = PyTorch (max logit diff 9.5e-6); Guard verdicts with the real model; simulation finds 6 (5 since the two-sign rule of 2026-12-25); plus the existing engine parity 4842/4842 | 7/7 (x86_64 emulator) |

Found and fixed while testing on the emulator:
- The default-network callback reported the VPN itself, so lookups were forwarded to the Guard's own address and
  timed out. The Guard now follows the best *non-VPN* network and never forwards to its own addresses.
- A blocking tunnel read kept the interface alive after "Turn off". It now uses non-blocking reads with poll.

### Checklist for a real phone
1. Install the APK. In the Network tab, turn the Guard on and accept the VPN dialog (and notifications on Android 13+).
2. Browse, open WhatsApp, YouTube and a bank app for 10 minutes. Internet must work normally, and these apps must
   appear under "App activity" with their names (no alerts).
3. In Chrome, open `http://guard-test.yuga.invalid` (debug build). A High risk alert for Chrome and a notification
   must appear. (If Chrome refuses `.invalid` names without a lookup, use `adb shell ping -c1 guard-test.yuga.invalid`
   instead; the alert then names "ADB shell".)
4. Open the alert, tap Block, then reload the page: it must fail to load. Unblock it again in "Blocked sites".
5. Switch between Wi-Fi and mobile data with the Guard on: internet must keep working.
6. Set Private DNS to a hostname (e.g. dns.google): the "Private DNS is on" notice must appear.
7. Turn the Guard off: the key icon disappears and internet works.
8. Airplane mode with the Guard off: checking a pasted SMS and a link still works exactly as before (all offline).
   With the Guard on and airplane mode on, lookups simply fail like without the Guard, and checks still work.
9. Force-stop Expose in Settings with the Guard on: Android removes the VPN and internet keeps working (no lock-out).
10. Run `adb shell am instrument -w -e class yuga.app.GuardVpnTest in.yuga.threatassistant.test/androidx.test.runner.AndroidJUnitRunner`
   (first `adb shell appops set in.yuga.threatassistant ACTIVATE_VPN allow`; on ColorOS/OPPO phones adb may not
   set app-ops, so instead turn the Guard on once in the app and accept the VPN request, then run the test).

## Phone check, 2026-12-25 (OPPO CPH2553, Android 15)

- Guard switch off and on: VPN removed and restored, internet works both ways.
- Forced crash (`am crash`) with the Guard on: VPN removed, internet keeps working. The Guard does **not** restart by
  itself; it comes back when Expose is next opened.
- Test-domain alert explained by Llama, validator passed: 41 to 82 s per explanation.
  The first run failed: the model copied the prompt's example app and words. Fixed by writing the app's name into the
  start of the headline and rewording the example. The sentence stays close to the example's wording.
- False alarms found in the log and fixed: `meeshoapi.com` and `googletagservices.com` (brand name inside a normal
  server name), and "DNS server changed" when switching from one network to another (the forwarder mixed two networks'
  details). The last fix has not been re-checked by switching networks.

## Two-sign rule and the alerts seen on the phone (2026-12-25)

| Alert on the phone (24 Dec) | Check | Cause | Now |
|---|---|---|---|
| `www.googletagservices.com`, "Unknown app", 41 times | brand look-alike (rule, no score) | brand name inside a server name | silent |
| `prod` / `events.meeshoapi.com`, Meesho | brand look-alike (rule) | same | silent |
| "DNS server changed", 2 times | resolver change (rule) | a network switch paired one network's id with the other's server, and this sign alerted alone | fixed; alone it is only logged |

A timer (`dns.beaconing`) and a DNS server change (`dns.resolver_changed`) never alert alone. Golden suite, measured
before and after this change (the two brand cases were already fixed by the earlier brand rule, so they passed both times):

| | Before | After |
|---|---|---|
| Benign cases that alerted | 2 of 79 (DNS change alone, timer alone) | 0 of 79 |
| Original 41 malicious cases caught | 41 | 38: the two timer-only cases and the DNS-change-only case are missed by design |
| With 3 new two-sign cases | n/a | 41 of 44 |

No model or threshold was changed. These are hand-written cases, not a measured rate on real traffic.

Lists that silence a check (for review): the 27 `heartbeat_domains` in `shared/network/dns_guard.yaml` (skip DGA and
timer checks, not brand or known-bad), `meeshoapi.com` as an official Meesho domain in `brand_list.csv`, and the top-10k
site allowlist shared with the link checker (**it also skips the brand check for subdomains of those sites**, e.g.
`*.googleusercontent.com`; open question).

## Measurements (N4)

Measured on 2026-12-24 on a real phone: OPPO CPH2553, Android 15, MediaTek MT6833 (arm64), Wi-Fi with Private DNS "Automatic". The phone was on USB power, so battery
could not be measured in this session.

| Measure | How | Result |
|---|---|---|
| Battery per day with the Guard on | Settings → Battery, 24 h normal use, Guard on vs off | TODO (needs a day off USB power) |
| Added DNS latency (with DNS-over-TLS) | `adb shell ping` of 60 never-seen names, Guard on vs off, screen awake | median 105 ms on vs 112 ms off; p90 138 vs 171 ms: **no measurable added delay** |
| Before DNS-over-TLS (same day) | same method, Guard forwarding plain UDP | median 148.5 ms on vs 95 ms off (+53 ms) |
| Memory of the Guard | `dumpsys meminfo` with the Guard on, app in background (same process as the app, models loaded) | 130 MB PSS (Java heap 17 MB, native heap 32 MB) |
| CPU when idle | `top` with the Guard on, app in background | 0% |
| Alerts per day on normal use | count after one day | TODO (one day of use); in the first test minutes no real app raised an alert |

The first version forwarded lookups as plain UDP, replacing Android's encrypted DNS (Private DNS "Automatic"): that
was 53 ms slower on this Wi-Fi and left lookups unencrypted. The Guard now forwards over DNS-over-TLS (port 853) to the
same server whenever Android was encrypting lookups on that network, checks the certificate, and falls back to plain
UDP if that fails (retried after 60 s). Code: `guard/DnsOverTls.kt`, the second and last place Expose opens a socket. On
the phone, Expose held established port-853 connections while lookups ran. One run with the screen locked showed much
slower lookups (median about 280 ms) that did not repeat with the screen awake; Wi-Fi power saving is the likely cause,
not confirmed.

Phone test results (same day): OnDeviceTest 7/7 (message, URL, DGA and flow `.pte` = PyTorch, max logit diff
≤ 9.5e-6; engine 4842/4842; Llama explains; history encrypted) and GuardVpnTest passed three times on Wi-Fi.


## DGA model (`dga_v1`)

Char-CNN (same architecture and training code as the message and URL models), 69,313 parameters,
`dga_v1.pte` 0.30 MB (XNNPACK fp32). Input: the registrable domain (eTLD+1), lower-case punycode, up to 64 characters.
Training data and licences: `docs/data_cards/dga_dataset.md`. Code: `ml/dga_model/`.

- Calibration: temperature 1.088 (validation).
- Thresholds, chosen on validation benign domains:
  - flag 0.5369: validation FPR 0.91%, the largest that stays ≤ 1% at the upper end of its 95% confidence range
    (first version: 0.4920, validation FPR 1.00%, no margin).
  - high 0.9763: target ≤ 0.1%.

### Test: 29,817 benign domains + 27,934 domains of 12 DGA families never seen in training

| Threshold | TP | FP | TN | FN | Recall (held-out families) | Benign FPR | Precision |
|---|---|---|---|---|---|---|---|
| flag | 18,958 | 273 | 29,544 | 8,976 | 67.87% | 0.92% | 98.58% |
| high | 15,910 | 31 | 29,786 | 12,024 | 56.96% | 0.10% | 99.81% |

- ROC AUC 0.9226, PR AUC 0.9377.
- Precision depends on the test mix: about half the test domains are DGA here, but far fewer are on a real phone.
- **Flag threshold changed once (2026-12-25).** The first threshold (0.492) gave 1.03% benign FPR on test, over the 1%
  target. The new one was chosen from validation data only (rule above); test went from 1.03% to 0.92% FPR and from
  68.33% to 67.87% recall. The test set had already been seen once, so the margin rule was adopted knowing the first
  result: treat 0.92% as slightly optimistic.
- On the phone, domains on the allowlist (top 10k sites) never reach the model, and a flag alone is only SUSPICIOUS,
  so the false alarms a user sees must be measured on the phone (N4).
- Without the two word-list families: 18,788/21,934 = 85.7% recall (flag), 72.5% (high).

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
