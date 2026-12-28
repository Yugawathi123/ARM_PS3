"""Policy v2 (arch 4.3): fixed precedence from shared/policy/policy.yaml. Pure function of its inputs.

decide(bundle) -> {"verdict", "rule_row", "rule_id", "reason", "counted": [...], "ml_bands": {...}}

bundle:
  input_ok         bool (False -> row 1)
  signals          list of signal dicts. Rules: {"id", "severity"}. ML: {"id": "ml.message"|"ml.url", "band":
                   "none"|"flag"|"high", "url"?}. Unknown or malformed entries are ignored (no evidence).
  failed           list of detector ids that errored or timed out
  links            list of {"url", "allowlisted": bool, "official": bool} for the links in the input
  everyday         routine-message type from rule_engine.everyday_type ("otp", "missed_call", ...) or None
"""
from functools import lru_cache
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "shared" / "policy" / "policy.yaml"
BANDS = ("none", "flag", "high")


@lru_cache(maxsize=1)
def load_policy(path=POLICY):
    p = yaml.safe_load(open(path, encoding="utf-8"))
    group_of = {sid: g for g, ids in p["independence_groups"].items() for sid in ids}
    return p, group_of


def _drop(band):
    return BANDS[max(0, BANDS.index(band) - 1)] if band in BANDS else "none"


def _result(row, rid, verdict, reason, **extra):
    return {"verdict": verdict, "rule_row": row, "rule_id": rid, "reason": reason,
            **{k: v for k, v in extra.items() if v is not None}}


def decide(bundle):
    pol, group_of = load_policy()
    version = pol["version"]
    if not bundle.get("input_ok", True):
        return _result(1, "unsupported_input", "UNSUPPORTED_INPUT", "Empty, too long or unreadable input.",
                       policy_version=version)

    sigs = [s for s in (bundle.get("signals") or []) if isinstance(s, dict) and s.get("id")]
    links = bundle.get("links") or []
    failed = list(bundle.get("failed") or [])

    if any(s["id"] == "url.feed_hit" for s in sigs):
        return _result(2, "feed_hit", "HIGH_RISK", "A link is on the offline list of reported phishing sites.",
                       policy_version=version)
    crit = [s["id"] for s in sigs if s.get("severity") == "critical"]
    if crit:
        return _result(3, "critical_rule", "HIGH_RISK", "Critical warning sign: " + ", ".join(sorted(set(crit))),
                       policy_version=version)

    # row 4: allowlist lowers ML-only evidence by one band
    allowed = {l["url"] for l in links if l.get("allowlisted")}
    all_links_allowed = bool(links) and all(l.get("allowlisted") for l in links)
    # row 4b: a recognised routine message (OTP, missed call, bank alert, ...) with no medium/critical rule signal
    # and no unofficial link: the message model alone may not warn. Rules, link checks and the URL model still count.
    everyday = bundle.get("everyday")
    routine = bool(everyday) and not any(s.get("severity") == "medium" for s in sigs) \
        and all(l.get("official", l.get("allowlisted")) for l in links)
    ctx = everyday if routine else None
    official = {l["url"] for l in links if l.get("official", l.get("allowlisted"))}
    bands = {}
    for s in sigs:
        if not s["id"].startswith("ml."):        # ml.message, ml.url, ml.flow (network)
            continue
        b = s.get("band") if s.get("band") in BANDS else "none"
        if s["id"] == "ml.url" and s.get("url") in allowed:
            b = _drop(b)
        if s["id"] == "ml.message" and all_links_allowed:
            b = _drop(b)
        if routine and (s["id"] == "ml.message" or s.get("url") in official):
            b = "none"
        key = s["id"] + ("|" + s["url"] if s.get("url") else "")
        bands[key] = b

    # row 5: independent medium-strength units
    units = set()
    for s in sigs:
        if s.get("severity") == "medium":
            units.add(group_of.get(s["id"], s["id"]))
    if any(b == "high" for b in bands.values()):
        units.add("ml")
    flag_only = any(b == "flag" for b in bands.values())
    counted = sorted(units)
    if len(units) >= 2:
        return _result(5, "combined_signals", "HIGH_RISK", "Two or more independent warning signs.",
                       counted=counted, ml_bands=bands, policy_version=version, benign_context=ctx)
    if len(units) == 1 or flag_only:
        why = "One warning sign." if units else "The wording or link resembles known scams (ML only)."
        return _result(5, "combined_signals", "SUSPICIOUS", why, counted=counted, ml_bands=bands,
                       policy_version=version, benign_context=ctx)

    if failed:
        return _result(6, "detector_failure", "INCONCLUSIVE",
                       "A check could not finish (" + ", ".join(sorted(set(failed))) + "), so Expose cannot say "
                       "nothing was found.", ml_bands=bands, policy_version=version, benign_context=ctx)
    return _result(7, "nothing_found", "SAFE_UNVERIFIED", "No threats found (not verified safe).",
                   ml_bands=bands, policy_version=version, benign_context=ctx)
