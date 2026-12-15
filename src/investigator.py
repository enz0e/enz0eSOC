"""enz0eSOC: summarize one SID from EVE stdin. No network or database access."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import sys


def query_names(event):
    # Only inspect DNS metadata attached to this alert.
    dns = event.get("dns")
    if not isinstance(dns, dict):
        return set()
    queries = dns.get("queries", [])
    records = [dns] + (queries if isinstance(queries, list) else [])
    return {r["rrname"].lower().rstrip(".") for r in records
            if isinstance(r, dict) and isinstance(r.get("rrname"), str)
            and r["rrname"].rstrip(".")}


def investigate(lines, sid, reveal=False, limit=10):
    aliases = {}
    def label(kind, value):
        if not isinstance(value, str) or not value:
            return "unknown"
        if reveal:
            return value
        mapping = aliases.setdefault(kind, {})
        return mapping.setdefault(value, f"{kind}-{len(mapping)+1}")

    routes, domains, sources = Counter(), Counter(), Counter()
    first = last = None
    hits = bad = untimed = unnamed = 0
    for line in lines:
        try:
            event = json.loads(line)
            if event.get("event_type") != "alert":
                continue
            rule = event["alert"]["signature_id"]
            if type(rule) is not int:
                raise ValueError
        except (ValueError, AttributeError, TypeError, KeyError, RecursionError):
            bad += 1
            continue
        if rule != sid:
            continue
        hits += 1
        try:
            t = datetime.fromisoformat(event["timestamp"])
            if t.tzinfo is None:
                raise ValueError
            t = t.astimezone(timezone.utc)
            first = min(first or t, t)
            last = max(last or t, t)
        except (KeyError, TypeError, ValueError, OverflowError):
            untimed += 1
        src = label("host", event.get("src_ip"))
        dst = label("host", event.get("dest_ip"))
        proto = event.get("proto")
        if proto not in ("TCP", "UDP", "ICMP", "IPv6-ICMP", "SCTP"):
            proto = "other/unknown"
        port = event.get("dest_port")
        if type(port) is not int or not 0 <= port <= 65535:
            port = None
        sources[src] += 1
        routes[src, dst, proto, port] += 1
        names = query_names(event)
        unnamed += not names
        for name in sorted(names):
            domains[label("domain", name)] += 1

    return dict(sid=sid, matches=hits, skipped_input_rows=bad,
                first_utc=first and first.isoformat(), last_utc=last and last.isoformat(),
                missing_valid_time=untimed, alerts_without_dns_name=unnamed,
                distinct_source_ips=len(sources)-int("unknown" in sources),
                distinct_dns_names=len(domains), redacted=not reveal,
                top_sources=sources.most_common(limit),
                top_routes=[dict(source=s, destination=d, protocol=p, dest_port=n, matches=c)
                            for (s,d,p,n),c in routes.most_common(limit)],
                top_dns_names=domains.most_common(limit))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sid", type=int, default=2027757)
    parser.add_argument("--reveal", action="store_true", help="Print private IPs and names locally")
    args = parser.parse_args()
    print(json.dumps(investigate(sys.stdin.buffer, args.sid, args.reveal), indent=2))
