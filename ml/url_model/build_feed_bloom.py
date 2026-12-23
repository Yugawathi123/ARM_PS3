"""Build the offline threat-feed Bloom filter from the phishing lists in ml/data/raw.

Sources (--sources, comma-separated; default = only lists whose licence allows shipping them in the app,
see docs/data_cards/threat_lists.md):
  phishing_database   Phishing.Database ACTIVE links (MIT, phish.co.za): URL keys for links with a path or query;
                      a host key only when the host is also on its domains list. Domains-list entries alone and bare
                      homepage links add nothing (whole-site claims; the lists hold hacked/re-registered real sites).
                      Undated: every entry counts as reported on its snapshot date (file name), so a --cutoff build
                      before that date holds none.
  phishtank           PhishTank verified_online dumps (terms not confirmed: NOT shipped, comparison only)
  phiusiil            PhiUSIIL phishing URLs (CC BY 4.0; upstream sources not confirmed: NOT shipped)
OpenPhish is never used: its terms forbid redistribution.

  --cutoff 2026-10-01   only feed entries reported before the cutoff (PhiUSIIL counts as old). This is the
                        EVALUATION filter: it is what a phone updated on the cutoff day would hold, and it is
                        tested on phishing reported after that day.
  (no cutoff)           every entry: the SHIPPED filter.

Host-level keys (block the whole host) are added only when all hold:
  - the report is dated and at most HOST_KEY_MAX_AGE_DAYS old (dedicated phishing domains live for days or
    weeks; an old report is more likely a hacked site that has since been cleaned). PhiUSIIL is undated.
  - the host is not a shortener or a user-content platform, and its registrable domain is not among the benign
    URLs (train/val), the allowlist, or the Tranco top 1M (platforms such as bio.site or tr.ee are)
Everything else only gets exact-URL keys, and a URL key with an empty path is skipped for known-good domains
(a feed entry "google.com" would otherwise block Google's homepage).

Run: .venv/bin/python ml/url_model/build_feed_bloom.py [--sources a,b] [--cutoff YYYY-MM-DD] --out PATH
"""
import argparse
import bz2
import json
import re
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from core.url import normalize, lists                 # noqa: E402
from core.url.bloom import Bloom                      # noqa: E402
from ml.paths import DATA_RAW, DATA_PROCESSED         # noqa: E402

FP_RATE = 1e-7
HOST_KEY_MAX_AGE_DAYS = 365


SHIPPED_SOURCES = ("phishing_database",)
ALL_SOURCES = ("phishing_database", "phishtank", "phiusiil")


def _pdb_file(kind):
    d = DATA_RAW / "phishing_database"
    files = sorted(d.glob(f"phishing-{kind}-ACTIVE_*.txt"))
    if not files:
        raise SystemExit(f"missing {d}/phishing-{kind}-ACTIVE_YYYYMMDD.txt (scripts/fetch_threat_lists.sh)")
    f = files[-1]                                       # newest snapshot only: older ones hold inactive entries
    return f, pd.Timestamp(re.search(r"_(\d{8})\.txt$", f.name).group(1), tz="UTC")


def _lines(f):
    for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            yield line


def pdb_domains():
    """Hosts on the Phishing.Database domains list. Used only to confirm a host key for a host that the links list
    also names: a domain on the domains list alone adds no key, because that list also holds once-legitimate sites
    (hacked or re-registered), and a host key would mark the whole site HIGH_RISK."""
    return {x.lower() for x in _lines(_pdb_file("domains")[0])}


def _pdb_rows():
    """Phishing.Database links. A bare homepage link (no path, no query) is a whole-site claim, like a domains-list
    entry, so it adds no key either."""
    f, t = _pdb_file("links")
    for u in _lines(f):
        info = normalize.parse(u)
        if info.valid and (info.path or info.query):
            yield u, t


def feed_rows(sources=SHIPPED_SOURCES):
    """(url, time or None) for every entry of the chosen sources."""
    unknown = set(sources) - set(ALL_SOURCES)
    if unknown:
        raise SystemExit(f"unknown source(s) {sorted(unknown)}; choose from {ALL_SOURCES}")
    if "phishing_database" in sources:
        yield from _pdb_rows()
    if "phiusiil" in sources:
        ph = pd.read_csv(DATA_RAW / "phiusiil" / "PhiUSIIL_Phishing_URL_Dataset.csv", usecols=["URL", "label"])
        for u in ph.loc[ph.label == 0, "URL"]:
            yield u, None
    if "phishtank" in sources:
        for f in sorted((DATA_RAW / "phishtank").glob("verified_online_*.csv.bz2")):
            pt = pd.read_csv(bz2.open(f, "rt", encoding="utf-8", errors="replace"),
                             usecols=["url", "submission_time"])
            for u, t in pt.values:
                yield u, (pd.Timestamp(t).tz_convert("UTC") if pd.notna(t) else None)


def benign_etld1s():
    out = set()
    with open(DATA_PROCESSED / "urls.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["label"] == "benign" and r["split"] != "test_time":
                out.add(r["group"])
    return out


def tranco_etld1s():
    import csv
    out = set()
    with open(DATA_RAW / "tranco.csv", newline="") as f:
        for row in csv.reader(f):
            info = normalize.parse(row[1].strip().lower())
            if info.valid:
                out.add(info.etld1)
    return out


def build(cutoff=None, sources=SHIPPED_SOURCES):
    cut = pd.Timestamp(cutoff, tz="UTC") if cutoff else None
    ref = cut if cut is not None else pd.Timestamp.now(tz="UTC")
    oldest = ref - pd.Timedelta(days=HOST_KEY_MAX_AGE_DAYS)
    safe_domains = benign_etld1s() | lists.allowlist()
    popular = tranco_etld1s()
    confirmed = pdb_domains() if "phishing_database" in sources else set()
    pdb_t = _pdb_file("links")[1] if "phishing_database" in sources else None
    keys, stats = set(), {"feed_rows": 0, "after_cutoff_skipped": 0, "invalid": 0, "host_keys": 0, "url_keys": 0}
    for url, t in feed_rows(sources):
        if cut is not None and t is not None and t >= cut:
            stats["after_cutoff_skipped"] += 1
            continue
        stats["feed_rows"] += 1
        info = normalize.parse(str(url))
        if not info.valid:
            stats["invalid"] += 1
            continue
        known_good = info.etld1 in safe_domains or info.etld1 in popular
        if info.path or info.query or not known_good:
            keys.add("u:" + info.canon)
            if info.query and (info.path or not known_good):   # never "u:google.com" from "google.com/?q=x"
                keys.add("u:" + info.host_ascii + info.path)
        else:
            stats["homepage_of_known_good_skipped"] = stats.get("homepage_of_known_good_skipped", 0) + 1
        dedicated = not (lists.is_shortener(info) or info.host_ascii in lists.user_content_hosts()
                         or info.etld1 in lists.user_content_hosts() or known_good)
        if t is not None and t == pdb_t and info.host_ascii not in confirmed:
            dedicated = False                           # Phishing.Database host keys need both lists to agree
        if dedicated and t is not None and t >= oldest:
            keys.add("h:" + info.host_ascii)
    stats["host_keys"] = sum(k.startswith("h:") for k in keys)
    stats["url_keys"] = len(keys) - stats["host_keys"]
    bloom = Bloom.for_capacity(len(keys), FP_RATE)
    for k in sorted(keys):
        bloom.add(k)
    return bloom, stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cutoff")
    ap.add_argument("--sources", default=",".join(SHIPPED_SOURCES))
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    sources = tuple(x.strip() for x in a.sources.split(",") if x.strip())
    bloom, stats = build(a.cutoff, sources)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    bloom.save(a.out)
    meta = {"sources": list(sources), "cutoff": a.cutoff, "m_bits": bloom.m, "k": bloom.k, "n": bloom.n,
            "expected_fp_rate": bloom.expected_fp_rate(), "bytes": (bloom.m + 7) // 8, **stats}
    Path(a.out).with_suffix(".json").write_text(json.dumps(meta, indent=2))
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
