"""Generate labelled DGA domains (synthetic=true) by running the open-source DGA re-implementations of
baderj/domain_generation_algorithms (GPL-2.0) on this PC, at build time only.

The GPL code is NOT copied into this repository and NOT shipped in the app: it is cloned into a separate folder and
each family's script is run as a separate process. Only its printed domains are kept (ml/data/raw/dga_generated/,
git-ignored), with the repo commit in the manifest (docs/data_cards/dga_dataset.md).

    git clone https://github.com/baderj/domain_generation_algorithms <DIR>
    .venv/bin/python ml/dga_model/generate_dga.py --src <DIR> [--per-family 3000]

Families whose script takes --date are run for many dates (2014-2026, fixed list); the rest with their defaults.
A script that fails, needs Python 2 or produces nothing is listed in the manifest as skipped, never guessed.
"""
import argparse
import datetime
import hashlib
import json
import random
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "ml" / "data" / "raw" / "dga_generated"
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z][a-z0-9-]{1,62}$")
DATES = sorted({(datetime.date(2014, 1, 1) + datetime.timedelta(days=random.Random(i).randrange(0, 4700))).isoformat()
                for i in range(48)})


def _hex8(i):
    return f"{random.Random(1000 + i).getrandbits(32):08X}"


# families whose script needs an argument that is not --date: fixed argument lists (seeds are random but fixed)
EXTRA = {
    "suppobox": [[str(s), "-t", f"{d} 12:00:00"] for s in (1, 2, 3) for d in DATES[:16]],
    "ramnit": [["-k", "-x", "200"]] * 3 + [["-s", _hex8(i), "-x", "200"] for i in range(10)],
    "dircrypt": [[_hex8(i)] for i in range(20)],
    "vawtrak": [[_hex8(i)] for i in range(20)],
    "dnschanger": [[str(random.Random(2000 + i).getrandbits(31))] for i in range(20)],
}


def script_of(fam_dir):
    py = sorted(fam_dir.glob("*.py"))
    for name in ("dga.py", "dgav3.py", "dgav2.py"):
        for p in py:
            if p.name == name:
                return p
    return py[0] if py else None


def run(script, args, timeout=30):
    try:
        r = subprocess.run([sys.executable, "-I", script.name, *args], cwd=script.parent, capture_output=True,
                           text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return [], "timeout"
    out = []
    for line in r.stdout.splitlines():
        tok = line.strip().split()[-1].lower().rstrip(".") if line.strip() else ""
        if DOMAIN.match(tok):
            out.append(tok)
    return out, (r.stderr.strip().splitlines() or [""])[-1][:160] if r.returncode else ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--per-family", type=int, default=3000)
    a = ap.parse_args()
    src = Path(a.src)
    commit = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    OUT.mkdir(parents=True, exist_ok=True)
    manifest = {"source": "https://github.com/baderj/domain_generation_algorithms", "licence": "GPL-2.0 (code only; "
                "run at build time, not copied or shipped)", "commit": commit, "synthetic": True, "families": {},
                "skipped": {}}
    for fam_dir in sorted(p for p in src.iterdir() if p.is_dir() and not p.name.startswith(".")):
        script = script_of(fam_dir)
        if script is None:
            manifest["skipped"][fam_dir.name] = "no Python script"
            continue
        takes_date = "--date" in script.read_text(errors="replace")
        got, err = [], ""
        if fam_dir.name in EXTRA:
            for args in EXTRA[fam_dir.name]:
                o, err = run(script, args)
                got += o
        elif takes_date:
            for d in DATES:
                o, err = run(script, ["-d", d])
                got += o
                if len(set(got)) >= a.per_family:
                    break
        if not got:
            got, err = run(script, [])
        uniq = list(dict.fromkeys(got))[: a.per_family]
        if not uniq:
            manifest["skipped"][fam_dir.name] = err or "no domains printed"
            continue
        (OUT / f"{fam_dir.name}.txt").write_text("\n".join(uniq) + "\n")
        manifest["families"][fam_dir.name] = {"n": len(uniq), "script": script.name,
                                              "runs": "fixed arguments" if fam_dir.name in EXTRA else
                                              ("dated" if takes_date else "defaults"),
                                              "sha256": hashlib.sha256("\n".join(uniq).encode()).hexdigest()}
        print(f"{fam_dir.name:24s} {len(uniq):5d}  e.g. {uniq[0]}")
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=1))
    print(f"{len(manifest['families'])} families, {sum(v['n'] for v in manifest['families'].values())} domains; "
          f"skipped {len(manifest['skipped'])}: {manifest['skipped']}")


if __name__ == "__main__":
    main()
