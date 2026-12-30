# Demo script

Screen recording of the phone (scrcpy or the built-in recorder). Airplane mode where noted, to show nothing goes
online. Every alert shown is real output of the app; the network scene uses the labelled Simulation and the debug test
name, never real malware.

## Before recording
- Debug or release build installed; Llama pushed (`scripts/push_llama.sh`) if the explanation is to be shown.
- History cleared; Guard off; notifications allowed.
- Text ready to paste: one real OTP message (yours, numbers hidden), one scam (e.g. the fake KYC SMS from the golden
  suite), one fake link (`https://hdfcbank-kyc-update.com/login`).

## Scene 1: messages and links (about 60 s)
1. **Airplane mode on.** "Everything runs on the phone."
2. Paste the normal OTP message → **Safe-looking**. "Normal OTPs are not flagged."
3. Paste the KYC scam → **High risk**. Show the shaded rule and underlined words, then "What to do" (1930).
4. If Llama is installed: tap the explanation. "Llama only rewrites the explanation; a validator checks it against the
   facts."
5. Paste the fake link → the link is split into parts and the look-alike is named. "Links are never opened."

## Scene 2: Network Guard (60 seconds)

| Time | On screen | Say |
|---|---|---|
| 0–8 s | Network tab, **Guard is off** | "Network Guard is off by default. It watches only the names of sites your apps look up." |
| 8–15 s | Turn the switch on; accept the VPN dialog; key icon appears | "It is a DNS-only VPN on the phone: no other traffic, no certificates, nothing uploaded." |
| 15–25 s | Open Chrome, load a normal site, then `guard-test.yuga.invalid` | "Normal browsing works. This test name is on the debug blocklist." |
| 25–35 s | Notification **High risk: Chrome** → tap it → alert with the reasons | "It names the app, the site, and why. Repeats are grouped, at most one notification per app per hour." |
| 35–42 s | Tap **Block**, reload in Chrome: page fails | "Blocking answers 'no such site' for every app." |
| 42–55 s | Back → Settings → Demo → **Try a simulation** → the 5 alerts (Chrome, WhatsApp, Flashlight) → open the Flashlight DGA alert | "A labelled simulation of synthetic lookups: a known phishing site, a bank look-alike, and a fake flashlight app calling machine-generated names on a timer, found by the DGA model running on the phone." |
| 55–60 s | Scroll to "What the Guard does and does not do"; turn the Guard off | "It cannot see encrypted traffic or apps with their own encrypted DNS. Turn it off and the phone is exactly as before." |

## Scene 3: capture file (optional, about 20 s)
- Settings → Advanced tools → **Analyse a capture file** → Try the demo capture.
- The demo capture (a home network with 4 attacks) gives High risk with 3 device alerts. Say: "This model was trained on office-network traffic, so it is used
  only for capture files, never for live alerts."

## Scene 4: automatic SMS check (about 30 s)
Not yet rehearsed with a real SMS: try it before recording.
- Settings → **Check new SMS automatically** → read the explanation → allow. Say: "Off by default; new messages only."
- From a second phone, send `Your SBI KYC expired. Update at http://sbi-kyc-test.top or call 9000012345`.
- Show the warning: site name not tappable, sender masked, no message text saved.
- With the Guard on, type `sbi-kyc-test.top` in Chrome → one "contacted" warning. Say "contacted", never "hacked".

## Scene 5: language (optional, about 10 s)
- Settings → Language → தமிழ் or हिन्दी, then open a result.

## If the test name does not alert in Chrome
Some browsers refuse `.invalid` names without looking them up (RFC 6761 allows this). This has not been checked on a
phone yet. If no alert appears, run `adb shell ping -c1 guard-test.yuga.invalid` on camera (the alert then names "ADB
shell"), or use the Simulation only.

## Notes for the voice-over
- Say "very likely" and "could be", never "safe" (the app says "Safe-looking: not a guarantee").
- Do not show real personal messages unless the numbers are hidden.
- The "ADB shell" and "This network" alerts in the emulator screenshots are from testing. On a phone, the network
  scene uses Chrome and the simulation.
