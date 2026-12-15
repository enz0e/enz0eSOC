"""Measure SID 2200000 timing locally. Only aggregate results leave stdout."""
import json
import statistics
import sys
from datetime import datetime, timezone


def measure(lines):
    times = []
    malformed = missing = 0
    for line in lines:
        try:
            event = json.loads(line)
            if event.get("event_type") != "alert" or event["alert"]["signature_id"] != 2200000:
                continue
        except (ValueError, AttributeError, KeyError, TypeError):
            malformed += 1
            continue
        try:
            stamp = datetime.fromisoformat(event["timestamp"])
            if stamp.tzinfo is None:
                raise ValueError
            times.append(stamp.astimezone(timezone.utc))
        except (TypeError, KeyError, ValueError, OverflowError):
            missing += 1
    times.sort()
    gaps = [(b-a).total_seconds() for a,b in zip(times, times[1:])]
    result = dict(valid_matches=len(times), invalid_timestamps=missing,
                  malformed_rows=malformed, intervals=len(gaps))
    if gaps:
        result.update(min_s=min(gaps), median_s=statistics.median(gaps),
                      max_s=max(gaps), within_1s_of_298_912=sum(
                          297.912 <= gap <= 299.912 for gap in gaps))
    return result


if __name__ == "__main__":
    print(json.dumps(measure(sys.stdin.buffer), indent=2))
