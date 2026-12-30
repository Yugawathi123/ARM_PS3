# Expose: handoff (current state, 2026-12-30)

## Where things are
| What | Where |
|---|---|
| Repository | `Yugawathi123/ARM_PS3` (public), branch `main` |
| Android app | `android/` (package `in.yuga.threatassistant`, minSdk 24, targetSdk 36, arm64 only) |
| Python reference engine | `core/`; tests in `tests/` |
| App text in three languages | `shared/i18n/translations.txt`, then `python3 scripts/make_strings.py` |
| Documents | `ARCHITECTURE.md`, `TECHNICAL_REPORT.md`, `DNS_GUARD.md`, `PRIVACY.md`, `EVALUATION.md`, `PROGRESS.md`, `DEMO_SCRIPT.md` |

## What the app does
Message and link check; optional automatic check of new SMS; optional DNS-only Network Guard, which also warns when an
app contacts a site that a message warned about; English, Hindi and Tamil; optional Llama 3.2 1B explanations.

## Tested
Phone (OPPO CPH2553, Android 15), 2026-12-30: 57/57 automated tests. Computer: 59 JVM tests and the Python suites.

## Still to do
1. Send real SMS from a second phone: app open, swiped away, phone locked, then a Guard match.
2. Run the offline test in airplane mode and capture the app's traffic.
3. Have a native speaker check the Hindi and Tamil text (`TRANSLATION_REVIEW.md`, older than the SMS screens).
4. Build and sign a release APK (`scripts/make_release_key.sh`, then `gradlew.bat :app:assembleRelease`).
5. Record the demo (`DEMO_SCRIPT.md`) and check the submission against the problem statement.

## Useful commands
```bash
python3 scripts/make_strings.py                  # regenerate app text
bash scripts/copy_assets_to_android.sh           # copy model, rule and Learn files into the app
bash scripts/check_no_own_connections.sh
.venv/bin/python tests/run_golden_v2.py
cd android && ./gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleDebug     # gradlew.bat on Windows
ADB=adb bash scripts/push_llama.sh               # optional Llama model (get it under Meta's licence first)
```
