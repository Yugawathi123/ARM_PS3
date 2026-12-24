"""Write artifacts/android/dns_replay.json: the DNS Guard's Simulation (replay) log, shown in the app as
"Simulation". It is SYNTHETIC: one hour of made-up lookups by ordinary apps, plus four planted problems, so the demo can
show alerts without real malware on the phone. The app replays it through a fresh DnsGuard (never the live one, never
saved to the alert log), so the same detectors and policy produce the alerts.

Planted: a known phishing name opened in Chrome, a brand look-alike opened from WhatsApp, a "flashlight" app that looks
up machine-generated names and checks in with a server every 2 minutes.
Run: .venv/bin/python ml/network_model/make_dns_replay.py
"""
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "shared" / "golden"))
import make_dns_golden as G                  # noqa: E402
from core.network.dns_guard import DnsGuard, load_dga_scorer   # noqa: E402


def main():
    rng = random.Random(11)
    ev = []
    apps = list(G.BENIGN.items())
    for k in range(220):
        app, names = apps[rng.randrange(len(apps))]
        ev.append(G.ev(rng.choice(names), rng.uniform(0, 3600), app=app))
    bad = G.known_bad_hosts(1)[0]
    ev.append(G.ev(bad, 600, app="com.android.chrome"))
    ev.append(G.ev("hdfcbank-kyc-update.com", 1500, app="com.whatsapp"))
    for f, d in G.dga_names(3):
        ev.append(G.ev(d, 2000 + rng.uniform(0, 30), app="com.flashlight.free.torch", uid=10333))
    for k in range(25):
        ev.append(G.ev("cdn-stat-sync.info", 300 + k * 120 + rng.uniform(-2, 2), app="com.flashlight.free.torch", uid=10333))
    ev.sort(key=lambda e: e["t_ms"])
    t0 = ev[0]["t_ms"]
    for e in ev:
        e["t_ms"] -= t0                                   # relative ms: the app adds "now" when it replays
    dga, cal = load_dga_scorer()
    g = DnsGuard(dga=dga, dga_cal=cal)
    shown = [(e["app"], e["qname"], r["policy"]["verdict"]) for e in ev if (r := g.process(e))["show"]]
    known = {"com.android.chrome": "Chrome", "com.whatsapp": "WhatsApp", "com.flashlight.free.torch": "Flashlight Free (made up)",
             "com.google.android.youtube": "YouTube", "com.google.android.gm": "Gmail", "com.instagram.android": "Instagram",
             "com.phonepe.app": "PhonePe", "net.one97.paytm": "Paytm", "com.google.android.apps.nbu.paisa.user": "Google Pay",
             "in.amazon.mShop.android.shopping": "Amazon", "com.flipkart.android": "Flipkart", "com.spotify.music": "Spotify",
             "com.netflix.mediaclient": "Netflix", "com.google.android.apps.maps": "Maps", "org.telegram.messenger": "Telegram"}
    labels = {a: known.get(a, a.split(".")[-1].capitalize()) for a in sorted({e["app"] for e in ev})}
    out = {"label": "Simulation: synthetic DNS log (not real traffic)", "labels": labels, "events": ev,
           "expected_alerts": [{"app": a, "qname": q, "verdict": v} for a, q, v in shown]}
    p = ROOT / "artifacts" / "android" / "dns_replay.json"
    json.dump(out, open(p, "w"), indent=0)
    print(f"{len(ev)} events, {len(shown)} alerts expected: {shown}")


if __name__ == "__main__":
    main()
