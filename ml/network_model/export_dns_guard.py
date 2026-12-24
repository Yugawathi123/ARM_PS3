"""Export the DNS Guard for the app: artifacts/android/dns_guard.json = shared/network/dns_guard.yaml + the dns_policy
table of shared/policy/policy.yaml + the reserved-address list of net_rules.yaml, so threat/dns/DnsGuard.kt uses the
same values as core/network/dns_guard.py. Run: .venv/bin/python ml/network_model/export_dns_guard.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from core.network import dns_guard as G      # noqa: E402
import yaml                                  # noqa: E402


def main():
    rules = yaml.safe_load(open(G.NET_RULES, encoding="utf-8"))
    out = {"schema_version": G.SCHEMA_VERSION, "config": G.config(), "policy": G.policy_table(),
           "lan_networks": rules["lan_networks"], "medium": list(G.MEDIUM),
           "test_domains_debug": ["guard-test.yuga.invalid"]}
    out["config"]["system_uids"] = {str(k): v for k, v in out["config"]["system_uids"].items()}
    p = ROOT / "artifacts" / "android" / "dns_guard.json"
    json.dump(out, open(p, "w", encoding="utf-8"), indent=1)
    print(f"{p.relative_to(ROOT)}: {len(out['config']['heartbeat_domains'])} heartbeat domains, "
          f"{len(out['policy']['rows'])} policy rows")


if __name__ == "__main__":
    main()
