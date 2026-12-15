"""enz0eSOC | Read Suricata EVE JSON lines from stdin. No automatic actions.
python3 alert_analyzer.py < /var/log/suricata/eve.json
Add --sid NUMBER to preview a rule and --ai for one local Ollama request.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import sys
from time import monotonic

MODEL = "qwen3.5:9b"
LABELS = {
    "ET DNS Query for .to TLD": "DNS query for a .to domain",
    "SURICATA IPv4 packet too small": "IPv4 decoder reported a packet too small",
    "SURICATA Ethertype unknown": "Unknown Ethernet type",
    "ET INFO Spotify P2P Client": "Spotify P2P client signature",
}
FIELDS = ["interpretation", "benign_alternative", "missing_evidence", "next_check"]
SCHEMA = dict(type="object", properties={k: {"type": "string"} for k in FIELDS},
              required=FIELDS, additionalProperties=False)


def scan(lines):
    counts, names, skipped = Counter(), {}, 0
    for line in lines:
        try:
            event = json.loads(line)
            if not isinstance(event, dict):
                raise ValueError
            if event.get("event_type") != "alert":
                continue
            a = event["alert"]
            sid, severity = a["signature_id"], a.get("severity")
            if type(sid) is not int or sid < 1:
                raise ValueError
            if type(severity) is not int or severity < 1:
                severity = 0
            key = (sid, severity)
            counts[key] += 1
            names[key] = str(a.get("signature", "unknown"))[:160]
        except (ValueError, KeyError, TypeError):
            skipped += 1
    return counts, names, skipped


def analyze(evidence):
    prompt = ("Review one aggregate Suricata rule match group. A count is not a "
              "count of incidents or distinct devices. Do not infer compromise, "
              "intent, duration, or specific hosts. Give one short sentence per "
              "field. Recommend only read-only verification. Evidence: "
              + json.dumps(evidence))
    body = dict(model=MODEL, prompt=prompt, format=SCHEMA, stream=False,
                think=False, options=dict(temperature=0, num_ctx=4096, num_predict=400))
    conn = HTTPConnection("127.0.0.1", 11434, timeout=180)
    try:
        conn.request("POST", "/api/generate", json.dumps(body),
                     {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"Ollama HTTP {response.status}. Check ollama list.")
        result = json.load(response)
    finally:
        conn.close()
    if result.get("done_reason") == "length":
        raise ValueError("Truncated model response")
    review = json.loads(result["response"])
    if (not isinstance(review, dict) or set(review) != set(FIELDS)
            or not all(isinstance(v, str) and v.strip() for v in review.values())):
        raise ValueError("Invalid model response")
    return review


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sid", type=int)
    parser.add_argument("--ai", action="store_true")
    args = parser.parse_args()
    if args.ai and args.sid is None:
        parser.error("Choose one --sid for manual review")
    counts, names, skipped = scan(sys.stdin.buffer)
    print(f"{sum(counts.values())} alerts | {len(counts)} SID/severity groups | {skipped} malformed rows")
    print("Severity  SID        Count  Local rule label (0 severity = unknown)")
    for key in sorted(counts, key=lambda k: (k[1] or 9999, -counts[k], k[0])):
        sid, severity = key
        if args.sid is None or sid == args.sid:
            print(f"{severity:8}  {sid:<9}  {counts[key]:5}  {ascii(names[key])}")
    if args.sid is None:
        return
    groups = [k for k in counts if k[0] == args.sid]
    if not groups:
        sys.exit("No matching SID in this input.")
    evidence = dict(sid=args.sid, groups=[
        dict(severity=k[1] or "unknown", matches=counts[k],
             label=LABELS.get(names[k], "Rule label withheld")) for k in groups])
    print("Model input data:", json.dumps(evidence), flush=True)
    if not args.ai:
        return
    if all(names[k] not in LABELS for k in groups):
        sys.exit("No approved label for this SID. Review LABELS before adding a generic description.")
    start = monotonic()
    review = analyze(evidence)
    now = datetime.now(timezone.utc)
    report = dict(created_utc=now.isoformat(), evidence=evidence, model=MODEL,
                  elapsed_seconds=round(monotonic()-start, 2), unverified_ai_review=review)
    directory = Path.home()/".local/share/enz0eSOC/reports"
    os.umask(0o077)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{now:%Y%m%dT%H%M%S%fZ}-{args.sid}.json"
    with path.open("x") as f:
        json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))
    print("Private report:", path)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"Analysis failed: {exc}")
