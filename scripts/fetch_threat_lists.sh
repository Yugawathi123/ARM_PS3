#!/usr/bin/env bash
# Downloads dated copies of the threat lists the app may ship (docs/data_cards/threat_lists.md) into ml/data/raw/
# and records their sha256 in ml/data/raw/phishing_database/SHA256SUMS. Build-time only: the app never downloads.
#   bash scripts/fetch_threat_lists.sh
# Then: .venv/bin/python ml/url_model/build_feed_bloom.py --out artifacts/android/feed.bloom
# Only lists whose licence was checked and approved go here. Not used, on purpose: OpenPhish (terms forbid
# redistribution), URLhaus / ThreatFox (account required, not-for-profit use only, no grant for derived lists).
set -euo pipefail
cd "$(dirname "$0")/.."
D=ml/data/raw/phishing_database
TS=$(date -u +%Y%m%d)
mkdir -p "$D"
for f in phishing-domains-ACTIVE phishing-links-ACTIVE; do
  out="$D/${f}_${TS}.txt"
  [[ -f $out ]] && { echo "have $out"; continue; }
  curl -fsSL --retry 3 --max-time 300 -o "$out.part" "https://phish.co.za/latest/$f.txt" && mv "$out.part" "$out"
  echo "$out: $(wc -l < "$out") lines"
done
(cd "$D" && sha256sum phishing-*-ACTIVE_*.txt > SHA256SUMS && cat SHA256SUMS)
