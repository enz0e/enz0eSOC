"""enz0eSOC 0.5. Preview by default. --run reviews selected groups via local Ollama."""
import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

from alert_analyzer import analyze, MODEL
from classifier import summarize

ROOT = Path.home()/".local/share/enz0eSOC/reports/triage"
LABELS = {2027757: "DNS query for a .to domain", 2200000: "IPv4 packet too small"}


def review(queue, run, domain):
    failed = False
    for row in queue:
        sid = row["sid"]
        if sid not in LABELS:
            continue
        group = dict(row, label=LABELS[sid])
        if row["context"].startswith("Decoder signature changed"):
            print(sid, "Signature needs manual verification")
            continue
        # Counts change frequently. Keep one completed review per context/model/day.
        day = datetime.now(timezone.utc).date().isoformat()
        key = [MODEL, sid, row["severity"], row["context"],
               domain if sid == 2027757 else None]
        digest = hashlib.sha256(json.dumps(key).encode()).hexdigest()[:24]
        path = ROOT / f"{day}-{sid}-{digest}.json"
        if path.exists():
            print(sid, "Already reviewed today", path)
            continue
        print("Model input", json.dumps(group), flush=True)
        if not run:
            continue
        try:
            result = analyze(group)
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            print(sid, "Review failed", type(exc).__name__, str(exc)[:150], file=sys.stderr)
            failed = True
            continue
        report = dict(created_utc=datetime.now(timezone.utc).isoformat(),
                      model=MODEL, evidence=group, unverified_ai_review=result)
        with tempfile.NamedTemporaryFile(mode="w", dir=ROOT, delete=False) as f:
            json.dump(report, f, indent=2)
        os.replace(f.name, path)
        print(json.dumps(result, indent=2), flush=True)
        print("Saved", path)
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prowlarr-domain", required=True)
    parser.add_argument("--run", action="store_true")
    args = parser.parse_args()
    domain = args.prowlarr_domain.lower().rstrip(".")
    summary = summarize(sys.stdin.buffer, domain)
    queue = summary.pop("review_queue")
    print("All input", json.dumps(summary))
    if not args.run:
        return review(queue, False, domain)
    os.umask(0o077)
    ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (ROOT/".lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit("Another review is running")
        from case_ai import batch
        result = review(queue, True, domain)
        return max(result, batch(limit=3))


if __name__ == "__main__":
    sys.exit(main())
