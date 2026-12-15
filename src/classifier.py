"""enz0eSOC 0.4: read EVE from stdin and print a redacted review queue."""
import argparse
from collections import Counter
import json
import sys
from investigator import query_names


def classify(e, domain):
    a = e["alert"]
    sid = a["signature_id"]
    if type(sid) is not int or not 1 <= sid <= 4294967295:
        raise ValueError
    sev = a.get("severity")
    if type(sev) is not int or not 1 <= sev <= 255:
        sev = 0
    reason = "Unreviewed rule"
    if sid == 2027757:
        names = query_names(e)
        if (domain and names == {domain} and e.get("proto") == "UDP"
                and e.get("dest_port") == 53
                and a.get("signature") == "ET DNS Query for .to TLD"):
            reason = "Domain referenced in Prowlarr logs; requesting process unverified"
        else:
            reason = "DNS context differs or is incomplete; review separately"
    elif sid == 2200000:
        reason = ("IPv4 decoder event; origin unknown"
                  if a.get("signature") == "SURICATA IPv4 packet too small"
                  else "Decoder signature changed or missing")
    return sid, sev, reason


def summarize(lines, domain=None):
    counts = Counter()
    skipped = 0
    for line in lines:
        try:
            e = json.loads(line)
            if e.get("event_type") == "alert":
                counts[classify(e, domain)] += 1
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            skipped += 1
    rows = []
    for (sid, sev, reason), n in counts.items():
        rows.append(dict(sid=sid, severity=sev or None, matches=n,
                         status="open", context=reason))
    rows.sort(key=lambda r: (r["severity"] or 1, -r["matches"], r["sid"]))
    return dict(matches=sum(counts.values()), skipped_rows=skipped, groups=len(rows),
                review_queue=rows)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--prowlarr-domain", help="Exact name observed in local Prowlarr logs")
    p.add_argument("--focus", action="store_true", help="Show only the two active cases")
    args = p.parse_args()
    result = summarize(sys.stdin.buffer, (args.prowlarr_domain or "").lower().rstrip("."))
    if args.focus:
        result["review_queue"] = [r for r in result["review_queue"]
                                  if r["sid"] in (2027757, 2200000)]
        result["scope"] = "Totals cover all alerts; queue shows two selected SIDs"
    print(json.dumps(result, indent=2))
