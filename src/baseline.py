"""enz0eSOC 0.7: compare hourly SID counts in one EVE stream. Read-only."""
from collections import Counter
from datetime import datetime, timezone
import json
import statistics
import sys
import time


def baseline(lines, now):
    target = int(now // 3600) - 1
    counts, minutes = Counter(), set()
    bad = 0
    for line in lines:
        try:
            e = json.loads(line)
            dt = datetime.fromisoformat(e["timestamp"])
            if dt.tzinfo is None:
                raise ValueError
            t = dt.timestamp()
            h = int(t // 3600)
            if not target-48 <= h <= target:
                continue
            if e.get("event_type") == "alert":
                sid = e["alert"]["signature_id"]
                if type(sid) is not int or sid <= 0:
                    raise ValueError
                counts[h, sid] += 1
            minutes.add(int(t // 60))
        except (ValueError, TypeError, KeyError, OverflowError, OSError, RecursionError):
            bad += 1
    coverage = Counter(m // 60 for m in minutes)
    history = [h for h in range(target-48, target) if coverage[h] >= 55]
    report = dict(hour_start_utc=datetime.fromtimestamp(target*3600, timezone.utc).isoformat(),
                  active_minutes=coverage[target], usable_prior_hours=len(history),
                  excluded_prior_hours=48-len(history), invalid_rows_or_times=bad)
    if coverage[target] < 55 or len(history) < 24:
        return dict(report, status="Insufficient EVE activity for comparison")
    rows = []
    for sid in sorted({s for h,s in counts if h == target or h in history}):
        values = [counts[h,sid] for h in history]
        med = statistics.median(values)
        mad = statistics.median(abs(x-med) for x in values)
        current = counts[target,sid]
        flag = "within threshold"
        if current and not max(values):
            flag = "new in window"
        elif abs(current-med) >= max(5, 4.5*mad, med*0.5):
            flag = "increase" if current > med else "decrease"
        rows.append(dict(sid=sid, current=current, median=med, prior_max=max(values), flag=flag))
    return dict(report, sids=len(rows), review=[r for r in rows if r["flag"]!="within threshold"],
                tracked=[r for r in rows if r["sid"] in (2027757,2200000)])


if __name__ == "__main__":
    print(json.dumps(baseline(sys.stdin.buffer, time.time()), indent=2))
