"""enz0eSOC 0.2 preview. Incremental local Suricata counter and timing monitor."""
import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import sqlite3
import time

HOME = Path.home()/".local/share/enz0eSOC/database"
EVE = Path("/var/log/suricata/eve.json")
SID = 2200000


def connect(path):
    db = sqlite3.connect(path, timeout=10)
    db.executescript("""
    CREATE TABLE IF NOT EXISTS cursor_state(
        id INTEGER PRIMARY KEY, file TEXT, pos INTEGER, anchor BLOB, boot TEXT,
        malformed INTEGER, missing_time INTEGER);
    CREATE TABLE IF NOT EXISTS counts(
        sid INTEGER, severity INTEGER, hits INTEGER, latest REAL,
        PRIMARY KEY(sid,severity));
    CREATE TABLE IF NOT EXISTS gaps(
        observed REAL, seconds REAL, boot_between INTEGER);
    """)
    return db


def anchor(f, pos):
    # Detect truncation and regrowth even if the inode stays unchanged.
    import hashlib
    start = max(0, pos-128)
    f.seek(start)
    return hashlib.sha256(f.read(pos-start)).digest()


def record(db, line, boot_epoch):
    e = json.loads(line)
    if e.get("event_type") != "alert":
        return 0
    a = e["alert"]
    sid, sev = a["signature_id"], a.get("severity")
    if type(sid) is not int or not 0 < sid <= 4294967295:
        raise ValueError
    if type(sev) is not int or not 0 < sev <= 255:
        sev = 0
    stamp = None
    try:
        dt = datetime.fromisoformat(e["timestamp"])
        if dt.tzinfo:
            stamp = dt.timestamp()
    except (KeyError, TypeError, ValueError, OverflowError):
        pass
    if sid == SID and stamp is not None:
        last = db.execute("SELECT max(latest) FROM counts WHERE sid=?", (sid,)).fetchone()[0]
        if last is not None and stamp > last:
            seconds = round(stamp-last, 6)
            if abs(seconds-298.912) > 1:
                db.execute("INSERT INTO gaps VALUES(?,?,?)",
                           (stamp, seconds, int(last < boot_epoch <= stamp)))
    db.execute("""INSERT INTO counts VALUES(?,?,1,?)
        ON CONFLICT(sid,severity) DO UPDATE SET hits=hits+1,
        latest=CASE WHEN latest IS NULL OR excluded.latest>latest
        THEN excluded.latest ELSE latest END""", (sid, sev, stamp))
    return int(stamp is None)


def batch(db, f, boot, boot_epoch):
    st = os.fstat(f.fileno())
    ident = f"{st.st_dev}:{st.st_ino}"
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT file,pos,anchor,boot,malformed,missing_time FROM cursor_state").fetchone()
        old, pos, digest, previous_boot, bad, missing = row or (None,0,None,None,0,0)
        if old != ident or pos > st.st_size or anchor(f,pos) != digest:
            if old:
                print("File changed or truncated. Reading current file from start.", flush=True)
            pos = 0
        if previous_boot and previous_boot != boot:
            print("Host boot changed since last checkpoint.", flush=True)
        f.seek(pos)
        more = True
        for _ in range(2000):
            line = f.readline()
            if not line.endswith(b'\n'):
                break
            pos = f.tell()
            try:
                missing += record(db, line, boot_epoch)
            except (KeyError, ValueError, TypeError, AttributeError, RecursionError):
                bad += 1
        if not line.endswith(b'\n'):
            more = False
        state = (ident, pos, anchor(f,pos), boot, bad, missing)
        if row != state:
            db.execute("INSERT OR REPLACE INTO cursor_state VALUES(1,?,?,?,?,?,?)", state)
            db.execute("DELETE FROM gaps WHERE rowid <= (SELECT max(rowid)-1000 FROM gaps)")
    return more


def status(db):
    print("Alerts, groups:", db.execute("SELECT coalesce(sum(hits),0),count(*) FROM counts").fetchone())
    print("Malformed, missing timestamps:", db.execute("SELECT malformed,missing_time FROM cursor_state").fetchone())
    print("SID, severity, matches")
    for row in db.execute("SELECT sid,severity,hits FROM counts ORDER BY hits DESC LIMIT 10"):
        print(*row)
    print("Recent SID 2200000 deviations in seconds, current host boot within gap")
    for gap, flag in db.execute("SELECT seconds,boot_between FROM gaps ORDER BY rowid DESC LIMIT 5"):
        print(gap, "yes" if flag else "no")


def main():
    import fcntl
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--follow", action="store_true")
    parser.add_argument("--status", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    HOME.mkdir(parents=True, exist_ok=True)
    if args.status:
        status(sqlite3.connect(f"file:{HOME}/monitor.db?mode=ro", uri=True))
        return
    lock = (HOME/"monitor.lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("Already running. Use --status.")
    db = connect(HOME/"monitor.db")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    epoch = next(int(x.split()[1]) for x in Path("/proc/stat").read_text().splitlines()
                 if x.startswith("btime "))
    while True:
        with EVE.open("rb") as f:
            while True:
                if batch(db, f, boot, epoch):
                    continue
                if not args.follow:
                    status(db)
                    return
                time.sleep(3)
                try:
                    if not os.path.samestat(os.fstat(f.fileno()), EVE.stat()):
                        while batch(db, f, boot, epoch):
                            pass
                        break
                except FileNotFoundError:
                    continue


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
