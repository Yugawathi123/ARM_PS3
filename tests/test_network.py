"""Network detector tests (no PyTorch needed; the flow model is skipped if its weights are absent).

  - packet parser: pcap and pcapng give the same packets; IPv6 text form = Python ipaddress
  - every rule fires on its attack capture and NOT on the benign home capture (positive + negative fixture per rule)
  - verdicts per scenario, detector failure -> INCONCLUSIVE floor, unreadable file -> UNSUPPORTED_INPUT
  - explanation: network template, network Llama answers checked by the shared validator
  (the Kotlin parity goldens are written by ml/network_model/export_android.py)

Run: .venv/bin/python tests/test_network.py
"""
import ipaddress
import json
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core import explain_v2, policy_v2                                     # noqa: E402
from core.network import synth, rules as R                      # noqa: E402
from core.network.engine import NetEngine                       # noqa: E402
from core.network.flows import flows_from_packets, FEATURES     # noqa: E402
from core.network.packets import read_pcap, ip6                 # noqa: E402

fails, n = [], 0


def check(cond, msg):
    global n
    n += 1
    if not cond:
        fails.append(msg)


def to_pcapng(pcap_path, out_path):
    """Rewrite a pcap as pcapng (SHB + IDB with if_tsresol=6 + EPBs) to test the pcapng reader."""
    buf = Path(pcap_path).read_bytes()
    def block(t, body):
        body += b"\x00" * ((4 - len(body) % 4) % 4)
        return struct.pack("<II", t, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", 1, 0, 262144) + struct.pack("<HHB3x", 9, 1, 6) + struct.pack("<HH", 0, 0))
    off = 24
    while off + 16 <= len(buf):
        sec, usec, incl, orig = struct.unpack_from("<IIII", buf, off)
        ts = sec * 1_000_000 + usec
        out += block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, incl, orig) + buf[off + 16:off + 16 + incl])
        off += 16 + incl
    Path(out_path).write_bytes(out)


def main():
    tmp = Path(tempfile.mkdtemp())
    paths = synth.write_all(tmp)
    E = NetEngine()
    have_model = E.model is not None

    # ---- parser
    a = list(read_pcap(paths["port_scan"]))
    to_pcapng(paths["port_scan"], tmp / "ps.pcapng")
    b = list(read_pcap(tmp / "ps.pcapng"))
    check(len(a) == len(b) and all((x.ts, x.src, x.dst, x.sport, x.dport, x.flags, x.payload) ==
                                   (y.ts, y.src, y.dst, y.sport, y.dport, y.flags, y.payload) for x, y in zip(a, b)),
          "pcapng and pcap give different packets")
    for addr in ["::1", "fe80::1", "2001:db8::", "2001:db8:0:0:1:0:0:1", "1:0:0:2:0:0:0:3", "::ffff:1.2.3.4",
                 "2001:0:0:1::", "0:0:1::"]:
        packed = ipaddress.IPv6Address(addr).packed
        check(ip6(packed) == ipaddress.IPv6Address(addr).compressed.replace("::ffff:1.2.3.4", "::ffff:102:304"),
              f"ip6 text form of {addr}: {ip6(packed)}")
    check(len(FEATURES) == 46, "46 features expected")

    # ---- rules: every rule has a positive capture, and stays quiet on the benign capture
    fired = {}
    for name in synth.SCENARIOS:
        fl, t = flows_from_packets(read_pcap(paths[name]))
        fired[name] = {s["id"] for s in R.signals(fl, t.arp)}
    covered = set().union(*(m for _, m, _ in synth.SCENARIOS.values()))
    rule_ids = {r["id"] for r in R.load()["rules"]} - {"net.feed_ip"}     # feed: tested below with a fixture
    check(rule_ids <= covered, f"rules without a positive capture: {sorted(rule_ids - covered)}")
    for name, (_, must, _) in synth.SCENARIOS.items():
        check(must <= fired[name], f"{name}: expected {sorted(must)}, fired {sorted(fired[name])}")
        check(fired[name] <= must, f"{name}: unexpected {sorted(fired[name] - must)}")
    check(not fired["benign_home"], f"benign home capture fired {fired['benign_home']}")

    # feed rule with a temporary blocklist
    (tmp / "feed.txt").write_text("# name: test feed\n45.61.136.12\n")
    fl, t = flows_from_packets(read_pcap(paths["beacon_backdoor"]))
    check(any(s["id"] == "net.feed_ip" and s["severity"] == "critical"
              for s in R.signals(fl, t.arp, feed_path=tmp / "feed.txt")), "feed rule")
    check(not any(s["id"] == "net.feed_ip" for s in R.signals(fl, t.arp, feed_path=tmp / "none.txt")), "no feed")

    # ---- verdicts
    # without the flow model (e.g. CI, where weights are not committed) the model detector fails, so a capture with
    # nothing found is INCONCLUSIVE, never SAFE (the guard rule); attacks are still found by the rules
    nothing = "SAFE_UNVERIFIED" if have_model else "INCONCLUSIVE"
    want = {"benign_home": nothing, "port_scan": "HIGH_RISK", "host_sweep": "SUSPICIOUS",
            "syn_flood": "HIGH_RISK", "brute_force": "HIGH_RISK" if have_model else "SUSPICIOUS", "demo": "HIGH_RISK",
            "dns_tunnel": "SUSPICIOUS", "dga": "SUSPICIOUS", "beacon_backdoor": "HIGH_RISK",
            "arp_spoof": "HIGH_RISK", "telnet_inbound": "SUSPICIOUS", "ftp_cleartext": nothing}
    reports = {}
    for name in synth.SCENARIOS:
        r = E.analyze_pcap(paths[name])
        reports[name] = r
        check(r["policy"]["verdict"] == want[name], f"{name}: verdict {r['policy']['verdict']}, want {want[name]}")
    r = E.analyze_pcap(b"definitely not a capture file....")
    check(r["policy"]["verdict"] == "UNSUPPORTED_INPUT", "garbage -> UNSUPPORTED_INPUT")
    pk = list(read_pcap(paths["benign_home"]))
    r = E.analyze_packets(pk, fail={"flow_model"})
    check(r["policy"]["verdict"] == "INCONCLUSIVE", f"model failure on benign -> {r['policy']['verdict']}")
    r = E.analyze_packets(list(read_pcap(paths["port_scan"])), fail={"flow_model"})
    check(r["policy"]["verdict"] == "HIGH_RISK", "rules still decide when the model fails")

    # ---- explanations: template + validator on network Llama answers
    # the evidence is built here (rule signal + the model's ml.flow signal) so these checks do not need the weights
    bf = [s for s in reports["brute_force"]["alerts"][0]["signals"] if s["id"] == "net.brute_force"]
    mlsig = {"id": "ml.flow", "detector": "yuga-flow-mlp", "model_version": "1.0.0", "calibrated_score": 0.999,
             "calibration_ece": None, "band": "high", "actor": "192.168.1.66", "target": "", "count": 40,
             "fact": "40 connections from 192.168.1.66 look like password guessing (brute force) to the traffic model",
             "span": None, "url": None}
    ev = {"threat_class": "network", "actor": "192.168.1.66", "signals": bf + [mlsig]}
    ev["policy"] = policy_v2.decide({"input_ok": True, "signals": ev["signals"], "failed": []})
    check(len(bf) == 1 and ev["policy"]["verdict"] == "HIGH_RISK", "brute force + model -> HIGH_RISK")
    check(explain_v2.template(ev)["action_ids"][0] == "isolate_device", "network template actions")
    check("attack" in explain_v2.template(ev)["headline"], "network template headline")
    check(explain_v2.chat_prompt(ev).endswith("This is very likely an attack"), "network headline start")
    pre = explain_v2.ASSISTANT_PREFIX
    good = pre + ('This is very likely an attack: 192.168.1.66 is guessing the SSH password on 192.168.1.10.", '
                  '"reasons": [], "action_ids": ["isolate_device", "change_router_password"]}')
    check(explain_v2.validate(good, ev)["status"] == "validated", f"good network answer: {explain_v2.validate(good, ev)}")
    bad_ip = pre + ('This is very likely an attack from 10.0.0.99.", "reasons": [], "action_ids": ["isolate_device"]}')
    check(explain_v2.validate(bad_ip, ev)["status"] == "rejected_entities", "invented IP must be rejected")
    bad_act = pre + ('This is very likely an attack.", "reasons": [], "action_ids": ["dont_click"]}')
    check(explain_v2.validate(bad_act, ev)["status"] == "rejected_ids", "message action on a network alert")
    off_topic = pre + ('This is very likely an attack to steal your OTP.", "reasons": [], "action_ids": ["isolate_device"]}')
    check(explain_v2.validate(off_topic, ev)["status"] == "rejected_ungrounded", "OTP is not in the network facts")
    soft = pre + ('This is very likely an attack but it is probably safe.", "reasons": [], "action_ids": ["isolate_device"]}')
    check(explain_v2.validate(soft, ev)["status"] == "rejected_wording", "softening wording rejected")

    print(f"{n - len(fails)}/{n} network checks passed (flow model {'on' if have_model else 'absent'})")
    for f in fails:
        print("FAIL", f)
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
