"""Write shared/golden/dns_cases.jsonl: golden cases for the phone DNS Guard (specs, not accuracy; the DGA model's
accuracy is in docs/DNS_GUARD.md). Each case is a short sequence of DNS events; the LAST event is judged.

  benign      lookups an ordinary Indian phone makes (apps, CDNs, push, banks, UPI, government, router set-up) -> no alert
  malicious   known phishing names, DGA names, brand look-alikes, beaconing, DNS hijack, resolver change, open Wi-Fi
  edge        ignored names, detector failures, repeat suppression
A case is judged on its last event, or (judge: "worst") on the strongest verdict over the sequence: a beaconing
signal fires once, when the schedule is first clear, and is then quiet for 6 hours.

Known-bad names come from the shipped filter's source (Phishing.Database links whose host is on both of its lists);
DGA names from held-out families (never in training). Run: .venv/bin/python shared/golden/make_dns_golden.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
OUT = ROOT / "shared" / "golden" / "dns_cases.jsonl"
T0 = 1_766_000_000_000          # fixed clock (ms)

BENIGN = {
    "com.android.chrome": ["www.google.com", "www.youtube.com", "en.wikipedia.org", "www.thehindu.com",
                           "timesofindia.indiatimes.com", "www.ndtv.com", "www.amazon.in", "www.flipkart.com",
                           "stackoverflow.com", "github.com", "www.irctc.co.in", "www.incometax.gov.in",
                           "uidai.gov.in", "www.india.gov.in", "cybercrime.gov.in", "www.rbi.org.in"],
    "com.google.android.youtube": ["rr4---sn-cvh7knek.googlevideo.com", "i.ytimg.com", "yt3.ggpht.com",
                                   "youtubei.googleapis.com"],
    "com.whatsapp": ["g.whatsapp.net", "mmg.whatsapp.net", "media.fmaa1-1.fna.whatsapp.net", "static.whatsapp.net"],
    "com.instagram.android": ["i.instagram.com", "scontent.cdninstagram.com", "graph.instagram.com",
                              "scontent.fmaa1-2.fna.fbcdn.net"],
    "com.phonepe.app": ["api.phonepe.com", "imgstatic.phonepe.com"],
    "net.one97.paytm": ["paytm.com", "securegw.paytm.in"],
    "com.google.android.apps.nbu.paisa.user": ["pay.google.com", "gpay-app.googleapis.com"],
    "com.sbi.lotusintouch": ["www.onlinesbi.sbi", "yonobusiness.sbi"],
    "com.snapwork.hdfc": ["netbanking.hdfcbank.com", "www.hdfcbank.com"],
    "com.application.zomato": ["www.zomato.com", "b.zmtcdn.com"],
    "in.swiggy.android": ["www.swiggy.com", "media-assets.swiggy.com"],
    "com.spotify.music": ["spclient.wg.spotify.com", "i.scdn.co", "audio-ak-spotify-com.akamaized.net"],
    "com.netflix.mediaclient": ["www.netflix.com", "occ-0-2087-2186.1.nflxso.net"],
    "com.google.android.gms": ["connectivitycheck.gstatic.com", "mtalk.google.com", "android.clients.google.com",
                               "firebaseinstallations.googleapis.com", "time.android.com", "play.googleapis.com"],
    "com.android.vending": ["play-lh.googleusercontent.com", "play-fe.googleapis.com"],
    "com.heytap.market": ["api-cn.heytapmobi.com"],
    "com.microsoft.teams": ["teams.microsoft.com", "login.microsoftonline.com"],
    "com.linkedin.android": ["www.linkedin.com", "media.licdn.com"],
    "com.jio.myjio": ["www.jio.com"],
    "com.myairtelapp": ["www.airtel.in"],
    "com.meesho.supply": ["prod.meeshoapi.com"],          # false alarm seen on a real phone, 2026-12-24
    "test.brand.servers": ["img.swiggyassets.com", "cdn.flipkartcontent.net"],   # made up: brand name + neutral word
    "com.truecaller": ["api4.truecaller.com"],
    "com.amazon.mShop.android.shopping": ["m.media-amazon.com", "images-eu.ssl-images-amazon.com"],
    "com.zoom.videomeetings": ["zoom.us"],
}
LOOKALIKE = ["hdfcbank-kyc-update.com", "sbi-yono-rewards.in", "paytm-kyc-verify.online", "phonepe-unblock.xyz",
             "icici-netbanking-login.com", "amaz0n-orders.top", "flipkart-bigsale-offer.shop",
             "incometax-refund-claim.online"]


def ev(q, t, app="com.android.chrome", uid=10100, qtype="A", answers=("93.184.216.34",), resolver="192.168.1.1",
       network="wifi-home", open_=False, rcode="NOERROR"):
    return {"t_ms": T0 + int(t * 1000), "uid": uid, "app": app, "qname": q, "qtype": qtype, "rcode": rcode,
            "answers": list(answers), "resolver": resolver, "network": network, "network_open": open_}


def known_bad_hosts(n):
    from core.url import normalize
    from core.url.bloom import Bloom, lookup
    b = Bloom.load(ROOT / "artifacts" / "android" / "feed.bloom")
    raw = ROOT / "ml" / "data" / "raw" / "phishing_database"
    links = sorted(raw.glob("phishing-links-ACTIVE_*.txt"))[-1].read_text().split()
    out = []
    for u in links:
        i = normalize.parse(u)
        if i.valid and not i.is_ip and lookup(b, normalize.parse(f"http://{i.host_ascii}/")) == "host" \
                and i.host_ascii not in out and not i.host_ascii.endswith((".local", ".arpa")):
            out.append(i.host_ascii)
        if len(out) >= n:
            break
    return out


def dga_names(n):
    from core.network.dns_guard import load_dga_scorer
    score, cal = load_dga_scorer()
    rows = [json.loads(l) for l in open(ROOT / "ml" / "data" / "processed" / "dga.jsonl") if '"test"' in l]
    fams = {}
    for r in rows:
        if r["label"] == "dga":
            fams.setdefault(r["family"], []).append(r["domain"])
    out = []
    for f in sorted(fams):
        for d in fams[f]:
            if score(d) >= cal["thresholds"]["high"]:
                out.append((f, d))
                break
    return out[:n]


def main():
    cases = []
    i = 0
    for app, names in BENIGN.items():
        for q in names:
            i += 1
            # each benign app looks its names up a few times first (normal repeat use), then the judged lookup
            cases.append({"id": f"benign.{app}.{q}", "label": "benign", "expect": "SAFE_UNVERIFIED",
                          "events": [ev(q, k * 3600 + i, app=app) for k in range(3)]})
    cases.append({"id": "benign.router_setup_name", "label": "benign", "expect": "SAFE_UNVERIFIED",
                  "events": [ev("routerlogin.net", 5, answers=["192.168.1.1"])]})
    cases.append({"id": "benign.push_heartbeat_regular", "label": "benign", "expect": "SAFE_UNVERIFIED",
                  "note": "FCM push checks in every 15 minutes: on the reviewed heartbeat list, never beaconing",
                  "events": [ev("mtalk.google.com", k * 900, app="com.google.android.gms") for k in range(12)]})
    cases.append({"id": "benign.ntp_regular", "label": "benign", "expect": "SAFE_UNVERIFIED",
                  "events": [ev("time.android.com", k * 600, app="android") for k in range(12)]})
    cases.append({"id": "benign.bursty_news_site", "label": "benign", "expect": "SAFE_UNVERIFIED",
                  "note": "many irregular lookups of a popular site are not a schedule",
                  "events": [ev("www.ndtv.com", t) for t in (0, 40, 41, 300, 1900, 1950, 2600, 4000, 4100, 7000)]})
    cases.append({"id": "benign.same_resolver", "label": "benign", "expect": "SAFE_UNVERIFIED",
                  "events": [ev("www.google.com", k) for k in range(30)]})
    cases.append({"id": "benign.second_network_new_resolver", "label": "benign", "expect": "SAFE_UNVERIFIED",
                  "note": "a different network with its own DNS server is not a change",
                  "events": [ev("www.google.com", k) for k in range(25)] +
                            [ev("www.google.com", 100, network="mobile-jio", resolver="49.45.0.1")]})

    # ---- Alerts seen on the real phone on 2026-12-24, and the rules that came out of them
    cases.append({"id": "benign.phone.googletagservices_unknown_app", "label": "benign", "expect": "SAFE_UNVERIFIED",
                  "judge": "worst", "events": [ev("www.googletagservices.com", k * 6, app="Unknown app", qtype="AAAA") for k in range(41)]})
    cases.append({"id": "benign.phone.meesho_events", "label": "benign", "expect": "SAFE_UNVERIFIED", "judge": "worst",
                  "events": [ev("events.meeshoapi.com", k * 14, app="com.meesho.supply") for k in range(2)] +
                            [ev("prod.meeshoapi.com", 30, app="com.meesho.supply")]})
    cases.append({"id": "benign.phone.resolver_changed_alone", "label": "benign", "expect": "SAFE_UNVERIFIED", "judge": "worst",
                  "note": "DNS server changed with nothing else wrong: logged, not an alert",
                  "events": [ev("pool.ntp.org", k, resolver="192.168.137.1") for k in range(25)] +
                            [ev("pool.ntp.org", 100, resolver="2405:200:800::11")]})
    cases.append({"id": "benign.timer_alone", "label": "benign", "expect": "SAFE_UNVERIFIED", "judge": "worst",
                  "note": "a regular schedule with no second sign",
                  "events": [ev("stats-sync-cdn.info", k * 300 + (k % 3), app="com.some.app") for k in range(10)]})
    for q in LOOKALIKE:
        cases.append({"id": f"malicious.lookalike.{q}", "label": "malicious", "expect": "SUSPICIOUS",
                      "events": [ev(q, 1)]})
    for q in known_bad_hosts(12):
        cases.append({"id": f"malicious.known_bad.{q}", "label": "malicious", "expect": "HIGH_RISK",
                      "events": [ev(q, 1, app="com.android.chrome")]})
    for f, d in dga_names(12):
        cases.append({"id": f"malicious.dga_new.{f}.{d}", "label": "malicious", "expect": "HIGH_RISK",
                      "note": "held-out family; high band + first lookup by this app",
                      "events": [ev(d, 1, app="com.fake.flashlight", uid=10321)]})
    cases.append({"id": "malicious.beaconing_unknown_domain", "label": "malicious", "expect": "SAFE_UNVERIFIED", "note": "MISSED BY DESIGN: a single weak sign no longer alerts", "judge": "worst",
                  "events": [ev("stats-sync-cdn.info", k * 300 + (k % 3), app="com.fake.flashlight") for k in range(10)]})
    cases.append({"id": "malicious.beaconing_every_minute", "label": "malicious", "expect": "SAFE_UNVERIFIED", "note": "MISSED BY DESIGN: a single weak sign no longer alerts", "judge": "worst",
                  "events": [ev("telemetry-node.click", k * 60, app="com.free.vpn.pro") for k in range(40)]})
    for q, ip in (("www.google.com", "192.168.0.10"), ("www.hdfcbank.com", "10.0.0.5"), ("www.sbi.co.in", "172.16.4.4"),
                  ("www.paytm.com", "100.64.1.1"), ("www.amazon.in", "127.0.0.2")):
        cases.append({"id": f"malicious.hijack.{q}", "label": "malicious", "expect": "SUSPICIOUS",
                      "events": [ev(q, 1, answers=[ip])]})
    cases.append({"id": "malicious.resolver_changed", "label": "malicious", "expect": "SAFE_UNVERIFIED", "note": "MISSED BY DESIGN: a single weak sign no longer alerts",
                  "events": [ev("www.google.com", k) for k in range(25)] +
                            [ev("www.google.com", 100, resolver="45.77.10.10")]})
    cases.append({"id": "malicious.fake_brand_on_heartbeat_domain", "label": "malicious", "expect": "SUSPICIOUS",
                  "note": "made up: a reviewed background domain must not hide a fake brand",
                  "events": [ev("hdfcbank-kyc.googleapis.com", 1)]})
    cases.append({"id": "malicious.resolver_changed_and_hijack", "label": "malicious", "expect": "SUSPICIOUS",
                  "events": [ev("www.google.com", k) for k in range(25)] +
                            [ev("www.google.com", 100, resolver="45.77.10.10", answers=["192.168.0.10"])]})
    cases.append({"id": "malicious.timer_and_fake_brand", "label": "malicious", "expect": "SUSPICIOUS", "judge": "worst",
                  "events": [ev("hdfcbank-kyc-update.com", k * 300, app="com.fake.flashlight") for k in range(10)]})
    cases.append({"id": "malicious.open_wifi", "label": "malicious", "expect": "SUSPICIOUS",
                  "events": [ev("www.google.com", 1, network="wifi-cafe", open_=True)]})

    cases.append({"id": "edge.local_name_ignored", "label": "edge", "expect": "SAFE_UNVERIFIED",
                  "events": [ev("printer.local", 1)]})
    cases.append({"id": "edge.reverse_lookup_ignored", "label": "edge", "expect": "SAFE_UNVERIFIED",
                  "events": [ev("10.1.168.192.in-addr.arpa", 1, qtype="PTR")]})
    cases.append({"id": "edge.single_label_ignored", "label": "edge", "expect": "SAFE_UNVERIFIED",
                  "events": [ev("wpad", 1)]})
    cases.append({"id": "edge.test_domain_debug", "label": "edge", "expect": "HIGH_RISK",
                  "note": "the debug build's safe live test name", "events": [ev("guard-test.yuga.invalid", 1)]})
    cases.append({"id": "edge.dga_model_failed", "label": "edge", "expect": "INCONCLUSIVE", "fail": ["dga_model"],
                  "events": [ev("someunknownshop.in", 1)]})
    cases.append({"id": "edge.feed_failed_on_dga", "label": "edge", "expect": "HIGH_RISK", "fail": ["feed"],
                  "note": "a broken feed does not hide other detectors' evidence",
                  "events": [ev(dga_names(1)[0][1], 1, app="com.fake.flashlight")]})
    cases.append({"id": "edge.open_wifi_once_a_day", "label": "edge", "expect": "SAFE_UNVERIFIED",
                  "events": [ev("www.google.com", 1, network="wifi-cafe", open_=True),
                             ev("www.google.com", 60, network="wifi-cafe", open_=True)]})
    cases.append({"id": "edge.beacon_once_per_6h", "label": "edge", "expect": "SAFE_UNVERIFIED",
                  "events": [ev("stats-sync-cdn.info", k * 300, app="com.fake.flashlight") for k in range(11)]})
    cases.append({"id": "edge.nxdomain_not_hijack", "label": "edge", "expect": "SAFE_UNVERIFIED",
                  "events": [ev("www.google.com", 1, rcode="NXDOMAIN", answers=[])]})
    with open(OUT, "w", encoding="utf-8") as f:
        for c in cases:
            f.write(json.dumps(c) + "\n")
    from collections import Counter
    print(len(cases), "cases", dict(Counter(c["label"] for c in cases)))


if __name__ == "__main__":
    main()
