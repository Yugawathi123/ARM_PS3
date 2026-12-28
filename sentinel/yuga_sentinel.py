#!/usr/bin/env python3
"""Expose Pi 5 Sentinel: on-device network intrusion detection for a home / small-office network. No cloud.

    # check a capture file (any Linux/Windows/macOS PC or the Pi)
    python3 sentinel/yuga_sentinel.py --pcap capture.pcap [--json report.json] [--llama]

    # live monitoring on the Pi (Pi as Wi-Fi access point, or on a mirrored switch port): needs root or CAP_NET_RAW
    sudo python3 sentinel/yuga_sentinel.py --iface wlan0 --dashboard 0.0.0.0:8080 [--llama]

    # timing benchmark on this machine (synthetic captures, no network access needed)
    python3 sentinel/yuga_sentinel.py --benchmark

Pipeline (docs/NETWORK.md): AF_PACKET raw socket (or pcap file) -> core/network/packets.py parser -> flow table
(CICFlowMeter-style features) -> every --interval seconds: behaviour rules + flow classifier on the last --history
seconds -> policy v2 per device -> alert (template explanation at once) -> optional Llama 3.2 1B through ExecuTorch
on the Arm CPU writes a plainer headline, shown only if the shared validator passes it.

Hailo note: this script never uses the AI HAT+. The flow MLP (17k parameters) runs in microseconds on the Cortex-A76.
Llama always runs on the CPU through ExecuTorch. An optional Hailo pipeline is described separately in docs/NETWORK.md.
Only standard library + numpy + PyYAML are needed for detection; Llama needs the ExecuTorch Python package.
"""
import argparse
import json
import os
import queue
import socket
import struct
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core import explain_v2                                              # noqa: E402
from core.network.engine import NetEngine, VERDICT_RANK                  # noqa: E402
from core.network.flows import FlowTable                                 # noqa: E402
from core.network.packets import parse, read_frames, LINKTYPE_ETHERNET   # noqa: E402

ETH_P_ALL = 0x0003
SOL_PACKET, PACKET_ADD_MEMBERSHIP, PACKET_MR_PROMISC = 263, 1, 1
STATE_DIR = Path(os.environ.get("YUGA_STATE", Path.home() / ".yuga"))


# ------------------------------------------------------------------------------------------------- Llama (optional)
class Explainer:
    """Background worker: Llama 3.2 1B (.pte, ExecuTorch, CPU) for HIGH_RISK / SUSPICIOUS alerts. The verdict and
    template are already on screen; the headline is replaced only when explain_v2.validate() says 'validated'."""

    def __init__(self, on_done):
        self.q = queue.Queue()
        self.on_done = on_done
        self.llm = None
        self.error = None
        threading.Thread(target=self._loop, daemon=True).start()

    def submit(self, key, ev):
        if explain_v2.llm_applicable(ev):
            self.q.put((key, ev))

    def _loop(self):
        while True:
            key, ev = self.q.get()
            try:
                if self.llm is None:
                    from ml.llm.llama_pte import LlamaPte
                    self.llm = LlamaPte()
                t0 = time.perf_counter()
                out, stats = self.llm.generate_guided(explain_v2.chat_prompt(ev), explain_v2.reason_ids(ev),
                                                      static_prefix=explain_v2.static_prefix(True),
                                                      deadline_ms=explain_v2.DEADLINE_MS,
                                                      headline_start=explain_v2.headline_start(ev))
                ms = (time.perf_counter() - t0) * 1e3
                v = explain_v2.validate(out, ev, elapsed_ms=ms)
                self.on_done(key, {"status": v["status"], "text": v["text"], "error": v.get("error"),
                                   "latency_ms": round(ms), "generator": "llama3.2-1b ExecuTorch (CPU)"})
            except Exception as e:          # Llama missing or failed: the template stays (graceful fallback)
                self.error = f"{type(e).__name__}: {e}"[:200]
                self.on_done(key, {"status": "not_run", "error": self.error})


# ------------------------------------------------------------------------------------------------- live monitor
class Sentinel:
    def __init__(self, interval=10.0, history=600.0, cooldown=600.0, use_llama=False, log=None):
        self.engine = NetEngine()
        self.table = FlowTable()
        self.done = deque()                 # finished flows (rolling history)
        self.arp = deque()
        self.interval, self.history, self.cooldown = interval, history, cooldown
        self.lock = threading.Lock()
        self.alerts = {}                    # key -> alert dict (shown on the dashboard)
        self.last_seen = {}                 # key -> (time, verdict rank)
        self.stats = {"started": time.time(), "packets": 0, "flows": 0, "last_analysis_ms": None, "cycles": 0,
                      "devices": 0}
        self.log = Path(log) if log else STATE_DIR / "alerts.jsonl"
        self.log.parent.mkdir(parents=True, exist_ok=True)
        self.explainer = Explainer(self._explained) if use_llama else None

    def feed(self, ts, frame, linktype=LINKTYPE_ETHERNET):
        p = parse(ts, frame, linktype)
        self.stats["packets"] += 1
        with self.lock:
            for f in self.table.add(p):
                self.done.append(f)
            if p.l3 == "arp":
                self.arp.append(p)

    def analyze(self, now=None):
        now = now or time.time()
        with self.lock:
            for f in self.table.expire(now):
                self.done.append(f)
            while self.done and self.done[0].last < now - self.history:
                self.done.popleft()
            while self.arp and self.arp[0].ts < now - self.history:
                self.arp.popleft()
            flows = list(self.done) + list(self.table.open.values())
            arp = list(self.arp)
        t0 = time.perf_counter()
        rep = self.engine.analyze_flows(flows, arp, self.stats["packets"], source="pi_capture")
        self.stats.update(last_analysis_ms=round((time.perf_counter() - t0) * 1e3, 1), flows=len(flows),
                          devices=rep["capture"]["devices"], cycles=self.stats["cycles"] + 1)
        for a in rep["alerts"]:
            self._raise(a, now)
        return rep

    def _raise(self, a, now):
        key = a["actor"] + "|" + ",".join(sorted({s["id"] for s in a["signals"]}))
        rank = VERDICT_RANK[a["policy"]["verdict"]]
        prev = self.last_seen.get(key)
        if prev and now - prev[0] < self.cooldown and rank >= prev[1]:
            with self.lock:
                r = self.alerts.get(key)
                if r:
                    r["last_seen"] = now
                    # same behaviour, still going: keep the alert but show the latest (larger) counts. A Llama
                    # headline written for the old numbers is dropped for the template (it could quote stale counts).
                    if sum(s.get("count", 0) for s in a["signals"]) > sum(s.get("count", 0) for s in r["evidence"]["signals"]):
                        r["signals"] = [{k: s.get(k) for k in ("id", "severity", "band", "fact")} for s in a["signals"]]
                        r["evidence"] = a
                        r["explanation"] = {"status": "template", "text": a["explanation"]["text"]}
            return
        self.last_seen[key] = (now, rank)
        rec = {"key": key, "time": now, "last_seen": now, "actor": a["actor"], "verdict": a["policy"]["verdict"],
               "signals": [{k: s.get(k) for k in ("id", "severity", "band", "fact")} for s in a["signals"]],
               "explanation": {"status": "template", "text": a["explanation"]["text"]}, "evidence": a}
        with self.lock:
            self.alerts[key] = rec
        print(f"[{time.strftime('%H:%M:%S')}] {rec['verdict']:15} {a['actor']}: "
              f"{rec['explanation']['text']['headline']}", flush=True)
        for s in rec["signals"]:
            print(f"      - {s['fact']}", flush=True)
        with open(self.log, "a", encoding="utf-8") as f:
            f.write(json.dumps({k: v for k, v in rec.items() if k != "evidence"}) + "\n")
        if self.explainer:
            self.explainer.submit(key, a)

    def _explained(self, key, res):
        with self.lock:
            if key in self.alerts:
                if res.get("status") == "validated":
                    self.alerts[key]["explanation"] = res
                else:
                    self.alerts[key]["explanation"]["llm_status"] = res.get("status")
        if res.get("status") == "validated":
            print(f"      Llama: {res['text']['headline']} ({res['latency_ms']} ms)", flush=True)

    def state(self):
        with self.lock:
            al = sorted(self.alerts.values(), key=lambda r: (VERDICT_RANK[r["verdict"]], -r["time"]))
            return {"stats": dict(self.stats), "alerts": [{k: v for k, v in r.items() if k != "evidence"} for r in al],
                    "actions": action_texts(), "llama": None if not self.explainer else (self.explainer.error or "on")}


def action_texts():
    c = explain_v2.catalog()
    return {a["id"]: {"text": a["text"], "link": a.get("link")} for a in c["network_actions"]}


def live(iface, s):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
    sock.bind((iface, 0))
    try:                                                    # promiscuous: see traffic of every device on the link
        idx = socket.if_nametoindex(iface)
        sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, struct.pack("iHH8s", idx, PACKET_MR_PROMISC, 0, b""))
    except OSError as e:
        print(f"warning: promiscuous mode not set ({e}); only this device's traffic is visible", file=sys.stderr)
    sock.settimeout(1.0)
    print(f"Expose Sentinel listening on {iface} (Ctrl+C to stop)", flush=True)
    nxt = time.time() + s.interval
    while True:
        try:
            frame = sock.recv(65535)
            s.feed(time.time(), frame)
        except socket.timeout:
            pass
        if time.time() >= nxt:
            s.analyze()
            nxt = time.time() + s.interval


def replay(path, s, speed=0.0):
    """Stream a capture through the LIVE pipeline in capture time (speed 0 = as fast as possible, 1 = real time).
    Same code path as --iface (feed -> rolling analysis every --interval capture seconds -> alerts -> Llama)."""
    nxt, t_wall0, t_cap0 = None, time.time(), None
    for ts, frame, lt, _ in read_frames(path):
        if t_cap0 is None:
            t_cap0, nxt = ts, ts + s.interval
        if speed > 0:
            lag = (ts - t_cap0) / speed - (time.time() - t_wall0)
            if lag > 0:
                time.sleep(lag)
        s.feed(ts, frame, lt)
        if ts >= nxt:
            s.analyze(now=ts)
            nxt = ts + s.interval
    if nxt is not None:
        s.analyze(now=nxt + s.table.timeout + 1)     # end of capture: every open flow is finished


# ------------------------------------------------------------------------------------------------- dashboard
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Expose Sentinel</title><style>
:root{--bg:#0f1226;--card:#1a1f3d;--txt:#eef0ff;--mut:#a9b0d6;--hi:#ff6b6b;--su:#ffb547;--ok:#3ddc97;--in:#8aa4ff}
body{margin:0;font:16px/1.45 system-ui,sans-serif;background:var(--bg);color:var(--txt)}
header{padding:16px 20px;border-bottom:1px solid #2a3060}h1{margin:0;font-size:20px}main{padding:16px 20px;max-width:960px}
.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:16px}.stat{background:var(--card);padding:10px 14px;border-radius:10px}
.stat b{display:block;font-size:20px}.card{background:var(--card);border-radius:12px;padding:14px 16px;margin:10px 0;border-left:6px solid var(--in)}
.HIGH_RISK{border-color:var(--hi)}.SUSPICIOUS{border-color:var(--su)}.SAFE_UNVERIFIED{border-color:var(--ok)}
.badge{font-weight:700;letter-spacing:.03em}.HIGH_RISK .badge{color:var(--hi)}.SUSPICIOUS .badge{color:var(--su)}.SAFE_UNVERIFIED .badge{color:var(--ok)}
.mut{color:var(--mut);font-size:14px}ul{margin:6px 0 0 18px;padding:0}li{margin:3px 0}.act{margin-top:8px}
.empty{color:var(--mut);padding:24px;text-align:center;background:var(--card);border-radius:12px}
</style></head><body><header><h1>&#128737; Expose Sentinel &middot; network monitor</h1>
<div class="mut">Runs on this device only. Nothing is sent to the internet.</div></header><main>
<div class="stats" id="stats"></div><div id="alerts"></div></main><script>
const W={HIGH_RISK:"&#9888; HIGH RISK",SUSPICIOUS:"&#9888; SUSPICIOUS",SAFE_UNVERIFIED:"&#10003; NOTE",INCONCLUSIVE:"? INCONCLUSIVE"};
function esc(s){return String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]))}
async function tick(){try{const r=await fetch('api/state');const s=await r.json();const st=s.stats;
document.getElementById('stats').innerHTML=[['Packets',st.packets],['Flows (window)',st.flows],['Devices',st.devices],
['Analysis',(st.last_analysis_ms??'-')+' ms'],['Llama',s.llama||'off']].map(x=>`<div class="stat">${x[0]}<b>${esc(x[1])}</b></div>`).join('');
const a=s.alerts;document.getElementById('alerts').innerHTML=a.length?a.map(x=>{const e=x.explanation.text||{};
const ll=x.explanation.status==='validated'?' <span class="mut">(explained by Llama on this device)</span>':'';
return `<div class="card ${x.verdict}"><div class="badge">${W[x.verdict]||x.verdict} &middot; ${esc(x.actor)}</div>
<div><b>${esc(e.headline||'')}</b>${ll}</div><ul>${x.signals.map(g=>`<li>${esc(g.fact)}</li>`).join('')}</ul>
<div class="act"><b>What to do:</b><ul>${(e.action_ids||[]).map(i=>`<li>${esc((s.actions[i]||{}).text||i)}</li>`).join('')}</ul></div>
<div class="mut">First seen ${new Date(x.time*1000).toLocaleTimeString()} &middot; last seen ${new Date(x.last_seen*1000).toLocaleTimeString()}</div></div>`}).join('')
:'<div class="empty">No warning signs so far. (This is not a guarantee that the network is safe.)</div>';}catch(e){}}
tick();setInterval(tick,5000);</script></body></html>"""


def dashboard(addr, s):
    host, port = addr.rsplit(":", 1)

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/api/state"):
                body, ctype = json.dumps(s.state()).encode(), "application/json"
            elif self.path in ("/", "/index.html"):
                body, ctype = PAGE.encode(), "text/html; charset=utf-8"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer((host, int(port)), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    if host not in ("127.0.0.1", "localhost"):
        print(f"dashboard on http://{host}:{port}/ (LAN). It is read-only and unauthenticated: "
              f"keep it on your own network.", flush=True)
    else:
        print(f"dashboard on http://{host}:{port}/", flush=True)
    return srv


# ------------------------------------------------------------------------------------------------- offline modes
def check_file(path, use_llama, out_json):
    rep = NetEngine().analyze_pcap(path)
    if use_llama:
        ex_done = {}
        ev_ex = Explainer(lambda k, r: ex_done.__setitem__(k, r))
        risky = [a for a in rep["alerts"] if explain_v2.llm_applicable(a)][:3]
        for i, a in enumerate(risky):
            ev_ex.submit(i, a)
        deadline = time.time() + explain_v2.DEADLINE_MS / 1000 * max(1, len(risky))
        while len(ex_done) < len(risky) and time.time() < deadline:
            time.sleep(0.5)
        for i, a in enumerate(risky):
            r = ex_done.get(i, {"status": "timeout"})
            a["explanation"] = r if r.get("status") == "validated" else {**a["explanation"], "llm_status": r.get("status"),
                                                                          "llm_error": r.get("error")}
    c = rep["capture"]
    print(f"Capture: {c['packets']} packets, {c['flows']} flows, {c['devices']} devices, {c['duration_s']} s "
          f"(analysed in {rep['latency_ms']['total']:.0f} ms)")
    print(f"Overall: {rep['policy']['verdict']} - {rep['explanation']['text']['headline']}")
    acts = action_texts()
    for a in rep["alerts"]:
        e = a["explanation"]["text"]
        tag = " [Llama, validated]" if a["explanation"].get("status") == "validated" else ""
        print(f"\n  {a['policy']['verdict']:15} {a['actor']}: {e['headline']}{tag}")
        for s in a["signals"]:
            print(f"      - {s['fact']}")
        for i in e["action_ids"]:
            print(f"      > {acts[i]['text']}")
    if out_json:
        json.dump(rep, open(out_json, "w"), indent=1, default=str)
        print(f"\nreport -> {out_json}")
    return rep


def benchmark():
    import tempfile
    from core.network import synth
    from core.network.packets import read_pcap
    from core.network.flows import flows_from_packets
    eng = NetEngine()
    rows = []
    with tempfile.TemporaryDirectory() as d:
        for name in ("benign_home", "port_scan", "syn_flood", "brute_force"):
            p = Path(d) / f"{name}.pcap"
            synth.build(name).write(p)
            t0 = time.perf_counter(); pk = list(read_pcap(p)); t1 = time.perf_counter()
            fl, tab = flows_from_packets(pk); t2 = time.perf_counter()
            times = []
            for _ in range(5):
                a = time.perf_counter(); eng.analyze_flows(fl, tab.arp, len(pk)); times.append(time.perf_counter() - a)
            # one Sentinel cycle = the last 10 s of flows
            last = max(f.last for f in fl)
            batch = [f for f in fl if f.first >= last - 10]
            bt = []
            for _ in range(20):
                a = time.perf_counter(); eng.analyze_flows(batch, [], 0); bt.append(time.perf_counter() - a)
            rows.append((name, len(pk), len(fl), (t1 - t0) * 1e3, (t2 - t1) * 1e3, sorted(times)[2] * 1e3,
                         len(batch), sorted(bt)[10] * 1e3))
    print(f"{'capture':14} {'packets':>8} {'flows':>6} {'parse ms':>9} {'flows ms':>9} {'analyse ms':>11} "
          f"{'10s batch':>10} {'batch ms':>9}")
    for r in rows:
        print(f"{r[0]:14} {r[1]:8} {r[2]:6} {r[3]:9.1f} {r[4]:9.1f} {r[5]:11.1f} {r[6]:10} {r[7]:9.2f}")
    import platform
    print(f"machine: {platform.machine()} {platform.processor() or ''} python {platform.python_version()}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--pcap", help="analyse a pcap / pcapng file and exit")
    ap.add_argument("--iface", help="monitor this interface live (Linux, root or CAP_NET_RAW)")
    ap.add_argument("--replay", help="stream a capture through the live pipeline (demo / test, no root needed)")
    ap.add_argument("--speed", type=float, default=0.0, help="with --replay: 1 = real time, 0 = as fast as possible")
    ap.add_argument("--hold", action="store_true", help="with --replay: keep the dashboard running afterwards")
    ap.add_argument("--dashboard", help="serve the local dashboard, e.g. 127.0.0.1:8080 or 0.0.0.0:8080 (LAN)")
    ap.add_argument("--json", help="with --pcap: write the full report here")
    ap.add_argument("--llama", action="store_true", help="explain HIGH_RISK/SUSPICIOUS alerts with Llama (ExecuTorch)")
    ap.add_argument("--interval", type=float, default=10.0, help="seconds between analyses (live)")
    ap.add_argument("--history", type=float, default=600.0, help="seconds of flows each analysis looks at (live)")
    ap.add_argument("--benchmark", action="store_true", help="time the pipeline on synthetic captures")
    a = ap.parse_args()
    if a.benchmark:
        return benchmark()
    if a.pcap:
        rep = check_file(a.pcap, a.llama, a.json)
        sys.exit(0 if rep["policy"]["verdict"] in ("SAFE_UNVERIFIED",) else 2)
    if not a.iface and not a.replay:
        ap.error("give --pcap FILE, --iface IFACE, --replay FILE or --benchmark")
    s = Sentinel(a.interval, a.history, use_llama=a.llama)
    if a.dashboard:
        dashboard(a.dashboard, s)
    if a.replay:
        replay(a.replay, s, a.speed)
        print(f"replay done: {len(s.alerts)} alerts, {s.stats['cycles']} analysis cycles, "
              f"last analysis {s.stats['last_analysis_ms']} ms", flush=True)
        while a.hold:
            time.sleep(3600)
        return
    try:
        live(a.iface, s)
    except PermissionError:
        sys.exit("live capture needs root or CAP_NET_RAW: sudo python3 sentinel/yuga_sentinel.py --iface ...")
    except KeyboardInterrupt:
        print("stopped")


if __name__ == "__main__":
    main()
