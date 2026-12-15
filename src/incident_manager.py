"""enz0eSOC 0.9.3: local review cases, keyed by UTC hour and SID."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import sys
import time
from baseline import baseline

ROOT = Path.home()/".local/share/enz0eSOC/database"
STATES = ["open", "investigating", "expected", "suspicious", "confirmed", "inconclusive"]


def scan(db, lines, end):
    from consolidate import preview, SIDS
    selected = []
    labels = {}
    def observe():
        for line in lines:
            if b'"alert"' in line:
                try:
                    event = json.loads(line)
                    a = event["alert"]
                    t = datetime.fromisoformat(event["timestamp"])
                    if t.tzinfo and end-3600 <= t.timestamp() < end:
                        if a["signature_id"] in SIDS:
                            selected.append(line)
                        labels[a["signature_id"]] = str(a["signature"])[:160]
                except (ValueError, TypeError, KeyError, RecursionError, OSError, OverflowError):
                    pass
            yield line
    data = baseline(observe(), end)
    if "status" in data:
        raise SystemExit(json.dumps(data))
    hour = data["hour_start_utc"]
    print(hour, "prior hours", data["usable_prior_hours"], "flags", len(data["review"]),
          "invalid rows", data["invalid_rows_or_times"])
    with db:
        for row in data["review"]:
            sid = row["sid"]
            label = labels.get(sid, "No signature in selected hour")
            db.execute("""INSERT INTO cases(hour,sid,label,evidence) VALUES(?,?,?,?)
                       ON CONFLICT(hour,sid) DO NOTHING""",
                       (hour, sid, label, json.dumps(row)))
            old = db.execute("SELECT evidence FROM cases WHERE hour=? AND sid=?", (hour,sid)).fetchone()
            if json.loads(old[0]) != row:
                print("Changed evidence, kept original for SID",sid)


    cases={sid:(i,json.loads(raw)["current"]) for i,sid,raw in db.execute(
        "SELECT id,sid,evidence FROM cases WHERE hour=?", (hour,)) if sid in SIDS}
    if len(cases)<2:
        return
    report=preview(selected,cases,end-3600)
    if any(report[k] for k in ("count_mismatches","excluded_alerts","skipped_rows","missing_flow_ids")):
        print("Grouping skipped: partial or conflicting evidence")
        return
    with db:
        db.execute("""CREATE TABLE IF NOT EXISTS stream_groups(
            id INTEGER PRIMARY KEY, hour TEXT UNIQUE NOT NULL, summary TEXT NOT NULL)""")
        if len(report["groups"])!=1 or len(report["groups"][0]["case_counts"])!=len(cases):
            print("No single group covers the full set. Cases remain separate.")
            return
        raw=json.dumps(report["groups"][0],sort_keys=True)
        db.execute("INSERT OR IGNORE INTO stream_groups(hour,summary) VALUES(?,?)",(hour,raw))
        i,old=db.execute("SELECT id,summary FROM stream_groups WHERE hour=?",(hour,)).fetchone()
        if old!=raw:
            print("Changed evidence. Preserved original group",i)
        else:
            print(f"Stream group G{i}: {len(cases)} cases, {report['alerts']} alerts, {report['flows']} flows")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--hour", help="UTC ISO hour start, e.g. 2026-12-15T18:00:00+00:00")
    sub.add_parser("list")
    u = sub.add_parser("review")
    u.add_argument("id", type=int)
    u.add_argument("state", choices=STATES)
    u.add_argument("note")
    h = sub.add_parser("history")
    h.add_argument("id", type=int)
    args = p.parse_args()
    os.umask(0o077)
    ROOT.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(ROOT/"cases.db",timeout=10)
    db.executescript("""
    CREATE TABLE IF NOT EXISTS cases(id INTEGER PRIMARY KEY, hour TEXT, sid INTEGER,
      label TEXT, evidence TEXT, state TEXT DEFAULT 'open', UNIQUE(hour,sid));
    CREATE TABLE IF NOT EXISTS decisions(case_id INTEGER, stamp TEXT, state TEXT, note TEXT);
    """)
    if args.cmd == "scan":
        end = int(time.time()//3600)*3600
        if args.hour:
            dt = datetime.fromisoformat(args.hour)
            if not dt.tzinfo or dt.timestamp()%3600 or dt.timestamp()+3600 > end:
                p.error("Specify a completed hour with timezone")
            end = int(dt.timestamp())+3600
        scan(db, sys.stdin.buffer, end)
    if args.cmd == "review":
        if not args.note.strip():
            p.error("Provide a review note")
        with db:
            if not db.execute("UPDATE cases SET state=? WHERE id=?", (args.state,args.id)).rowcount:
                p.error("Unknown case")
            db.execute("INSERT INTO decisions VALUES(?,?,?,?)",
                       (args.id,datetime.now(timezone.utc).isoformat(),args.state,args.note))
    if args.cmd == "history":
        for row in db.execute("SELECT stamp,state,note FROM decisions WHERE case_id=? ORDER BY rowid",(args.id,)):
            print(json.dumps(row))
        return
    for i,hour,state,label,evidence in db.execute("SELECT id,hour,state,label,evidence FROM cases ORDER BY hour DESC,id"):
        print(json.dumps(dict(case=i,hour=hour,state=state,label=label,**json.loads(evidence))))


if __name__ == "__main__":
    main()
