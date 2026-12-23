# Data card: threat lists (known-bad domains and links)

Checked on 2026-12-23. Licences and terms change: check them again before every new snapshot.
Rule for this project: only lists with an MIT/CC0-style licence are shipped in the app; GPL lists need the owner's
OK first; a list that needs an account or API key is not used without the owner's OK. An open licence on a list
does not cover data that was copied from a feed with stricter terms, so where each list's data comes from is checked too.

## Used (shipped in the app)

| List | Licence | What it is | Snapshot | Entries | Used for |
|---|---|---|---|---|---|
| Phishing.Database, `phishing-links-ACTIVE.txt` | MIT (Mitchell Krog, Nissar Chababy, Phishing.Database Contributors) | phishing URLs that were still online when the project last tested them | 2026-12-23 | 60,680 lines | `feed.bloom` URL keys, and host keys confirmed by the domains list |
| Phishing.Database, `phishing-domains-ACTIVE.txt` | MIT (same) | phishing hostnames, still online | 2026-12-23 | 393,434 lines | only to confirm a host key; adds no key by itself |

- Download: `https://phish.co.za/latest/`, with no account or key needed. `scripts/fetch_threat_lists.sh` saves dated copies
  in `ml/data/raw/phishing_database/` with a `SHA256SUMS` file. The sha256 values are also recorded in `ml/data/raw_manifest.json`.
- Notice: the MIT notice is kept in `shared/licenses/THIRD_PARTY_NOTICES.txt` and shipped in the APK as `THIRD_PARTY_NOTICES.txt`.
- Where the data comes from:
  - Neither the main repository nor its contribution hub (`Phishing-Database/phishing`) names any upstream feed.
    Entries come from community submissions, are checked by maintainers ("Community Safekeepers") and are re-tested with PyFunceble.
  - The two repositories' CI workflows (`sort.yml`, `truncate.yml`, `verification-comment.yml`) do not import any feed.
  - The tool that builds the published lists on phish.co.za is not public, so a bulk copy from another feed cannot be fully ruled out.
- Overlap check: done on 2026-12-23, against the local copies used for the URL test set, to see whether Phishing.Database copies those feeds.
  - OpenPhish feed of 2026-12-03: 18 of its 293 hosts are in Phishing.Database, and 0 of its 300 exact URLs.
  - PhishTank verified-online, reports from November 2026 on: 4 of 2,477 hosts, and 0 exact URLs.
  - A bulk copy would show far higher overlap, so the evidence points to independent collection.
- Filter build (`ml/url_model/build_feed_bloom.py`, default sources): 43,504 links with a path or query → 64,424 keys
  (15,151 host, 49,273 URL) at a 1e-7 false-positive rate, 270 KB.
  - A domains-list entry alone adds no key, and neither does a bare homepage link (no path, no query): both claim a whole site,
    and these lists also hold once-legitimate sites that were later hacked or re-registered.
    A host key (blocks the whole host) is made only when the host is on both lists.
  - Also never for shorteners, user-content platforms, or registrable domains in the Tranco top 1M, the allowlist or the benign training URLs.
  - Why: a first build that keyed every domains-list entry (709,862 keys, 2.98 MB) matched 7 of the 27,007 benign
    test URLs, all of them old PhiUSIIL "legitimate" homepages such as `apctt.org`, `amazonregistry.com` and `laposte.tg`.
    With the rule above it matches 0. The cost: 4 instead of 23 test phishing URLs are matched.

## Not used, and why

| List | Reason (checked 2026-12-23) |
|---|---|
| OpenPhish Community feed | Its README says "Non-commercial use only". Its terms forbid distributing the data or making it available to third parties, and forbid product development. Removed from `feed.bloom`. The local 2026-12-03 snapshot is still part of the URL **test** set on this PC (300 URLs, evaluation only, never trained on or shipped). |
| abuse.ch URLhaus, ThreatFox | Downloads need an account: keyless URLs return HTTP 410. Terms (updated 2026-10-21): free use only for not-for-profit purposes (§3.1); derivative works need consent (§7.3); data may not be used to train AI models without consent (§7.3); not under CC0 (§3.4 covers only Feodo Tracker, SSL Blacklist, YARAify). |
| Maltrail static trails (stamparm/trails) | Trails Community Data License 1.0: bundling in a product or offering to third parties needs written permission. (The Maltrail engine is MIT, but the trails data is not.) |
| C2IntelFeeds | CC BY-NC-SA 4.0 (non-commercial, share-alike): not an MIT/CC0-style licence. |
| The Block List Project, malware list | Unlicense, but it merges other lists (including Hagezi, GPL-3.0), so the open licence does not cover its data. The repository was archived on 2026-10-27. |
| Hagezi Threat Intelligence Feeds | GPL-3.0: needs the owner's OK (not asked). |
| DigitalSide Threat-Intel | MIT, but the domain list was last generated on 2024-10-18 (133 domains), and the live site did not respond. Too stale to be useful. |
| PhishTank | The developer page asks for an app key for automatic downloads. The terms page redirects to the home page and the footer links to a general Cisco EULA, so redistribution terms are **not confirmed**. Removed from the shipped `feed.bloom`. Owner's decision (2026-12-23): keep using it on this PC for URL-model training and testing for now; open question. |
| PhiUSIIL phishing URLs | CC BY 4.0 (credit: Prasad & Chandra 2024, UCI ML Repository, doi:10.1016/j.cose.2023.103545), but the dataset page does not say where its phishing URLs came from, so it may include PhishTank/OpenPhish data. Removed from the shipped `feed.bloom`. Owner's decision (2026-12-23): keep it for URL-model training for now; open question. |

**Malware / C2 domains:** no list met the rules above. On the phone, malware and C2 traffic is therefore detected
by the DGA model, beaconing, look-alike and DNS-hijack checks, not by a known-bad list.

**Network capture check, IP list** (`shared/network/ip_blocklist.txt`, inside `net_v1.json`): only abuse.ch Feodo Tracker
(CC0, abuse.ch terms §3.4; keyless download works), 5 IPs on 2026-12-23 (that list was last updated 2026-03-04).
The Emerging Threats `compromised-ips.txt` (1,835 of the former 1,840 IPs) was removed on 2026-12-23: no published licence.

## Known limits and risks

- Phishing.Database snapshots have no report date, so the time-split evaluation cannot include them: a filter
  "as of 2026-10-01" holds no entries. The end-to-end URL numbers are therefore measured without any feed (fair);
  the shipped filter's hits on the URL test set are reported separately and are optimistic.
- The filter is small and only covers phishing pages already reported and still online, so it adds little recall.
- The old filter in git history (`artifacts/android/feed.bloom`, commit de0c7f3, pushed) contains hashed keys of the
  300 OpenPhish URLs. The raw OpenPhish data was never committed. Owner's decision (2026-12-23): leave history as is.

## Results (before → after), 2026-12-23

| Check | Before (PhishTank + PhiUSIIL + OpenPhish) | After (Phishing.Database) |
|---|---|---|
| Golden suite | 325/325, 0 benign HIGH_RISK | 325/325, 0 benign HIGH_RISK |
| Tranco top 1M, filter matches | 0 | 0 |
| Tranco 10k sample, full engine | 1 HIGH_RISK (`hdfcbankvyapar.com`, look-alike rule, not the feed), 145 SUSPICIOUS | same |
| Messages test split: caught / benign non-safe | 97.50% / 0.41% | same |
| URLs time split: caught / benign non-safe / benign HIGH_RISK | 67.19% / 0.174% / 1 | 66.92% / 0.170% / 0 (no feed) |
| Shipped filter on test phishing / benign | 3,449 / 0 (includes the test phishing itself) | 4 / 0 |
| Filter size | 578 KB | 270 KB |

Files: `ml/eval/results/feed_before_shipped.json`, `feed_before_eval.json`, `feed_after_shipped.json`, `end_to_end_v2.json`.

## Allowlist source change (2026-12-23)
`shared/allowlist/etld1_allowlist.txt` (shipped as `allowlist_v2.txt`) is now built from the **Majestic Million**
(CC BY 3.0) top 10,000 plus every `gov.in` / `nic.in` domain in it (10,724 domains), instead of the Tranco top 10k.
Tranco merges Cloudflare Radar (CC BY-NC 4.0) and CrUX (CC BY-SA 4.0), and a custom Tranco list without them needs an
account. Only 3,791 domains are in both lists.

Effect:
- Golden suite: 325/325.
- Messages: unchanged.
- URL time split: caught 66.92% → 69.57%, benign non-safe 0.17% → 0.27% (deep links 0.28% → 0.71%),
  benign HIGH_RISK 0 → 0. Part of the rise is because the benign test set's Tranco homepages are no longer
  allowlisted automatically.

Tranco is still used on this PC only: as a training source of the URL model (existing model, not retrained), as an
exclusion list when building `feed.bloom`, and to measure false alarms.
