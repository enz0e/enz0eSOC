"""enz0eSOC 0.6: compare two EVE alert streams over their shared observed span."""
from bisect import bisect_left
from datetime import datetime, timezone
from statistics import median
import json
import sys

DNS, DECODER = 2027757, 2200000


def compare(lines):
    streams = {DNS: [], DECODER: []}
    bad = missing = 0
    for line in lines:
        try:
            e = json.loads(line)
            if e.get("event_type") != "alert":
                continue
            sid = e["alert"]["signature_id"]
            if sid not in streams:
                continue
        except (ValueError, KeyError, AttributeError, TypeError, RecursionError):
            bad += 1
            continue
        try:
            dt = datetime.fromisoformat(e["timestamp"])
            if dt.tzinfo is None:
                raise ValueError
            streams[sid].append(dt.timestamp())
        except (KeyError, ValueError, TypeError, OverflowError, OSError):
            missing += 1
    a, b = (sorted(s) for s in streams.values())
    out = dict(dns_matches=len(a), decoder_matches=len(b),
               malformed_rows=bad, invalid_selected_times=missing)
    if not a or not b:
        return dict(out, status="Missing one or both alert streams")
    # Collapse rapid DNS retries. Use the first timestamp of each burst.
    starts = [t for i, t in enumerate(a) if not i or t-a[i-1] > 2]
    lo, hi = max(a[0], b[0]), min(a[-1], b[-1])
    if hi <= lo:
        return dict(out, status="No shared time span")
    out.update(shared_hours=round((hi-lo)/3600, 3),
               dns_bursts_in_span=sum(lo <= t <= hi for t in starts),
               decoder_events_in_span=sum(lo <= t <= hi for t in b))
    # Exclude edge bursts lacking a full +/-30 s window in the shared span.
    distances = []
    for t in starts:
        if lo+30 <= t <= hi-30:
            i = bisect_left(b, t)
            distances.append(min(t-b[i-1], b[i]-t))
    out["eligible_dns_bursts"] = len(distances)
    if not distances:
        return dict(out, status="No complete comparison windows")
    out["median_nearest_decoder_seconds"] = round(median(distances), 3)
    out["within_seconds"] = {}
    # Union of decoder windows gives a reference for uniformly timed bursts.
    for w in (1, 5, 30):
        count = sum(d <= w for d in distances)
        left, right = lo+30, hi-30
        end, covered = left, 0
        for t in b:
            covered += max(0, min(right, t+w)-max(end, t-w))
            end = max(end, t+w)
        out["within_seconds"][w] = dict(bursts=count,
            observed_pct=round(100*count/len(distances), 2),
            time_covered_pct=round(100*covered/(right-left), 2) if right>left else None)
    return out


if __name__ == "__main__":
    print(json.dumps(compare(sys.stdin.buffer), indent=2))
