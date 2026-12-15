"""Rolling 30-day EVE chart index. Local data only, independent of monitor.db."""
from datetime import datetime
from pathlib import Path
from collections import defaultdict
import hashlib,json,os,sqlite3,time

def anchor(f,n):
    start=max(0,n-256)
    f.seek(start)
    return hashlib.sha256(f.read(n-start)).digest()

def connect(path):
    db=sqlite3.connect(path,timeout=10)
    db.executescript("""
    CREATE TABLE IF NOT EXISTS checkpoint(id INTEGER PRIMARY KEY,dev INTEGER,ino INTEGER,pos INTEGER,digest BLOB);
    CREATE TABLE IF NOT EXISTS minutes(h INTEGER PRIMARY KEY,mask INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS matches(h INTEGER,hash BLOB,sid INTEGER,PRIMARY KEY(h,hash)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS labels(sid INTEGER PRIMARY KEY,name TEXT,last_hour INTEGER);
    """)
    return db

def update(db,f,now):
    st=os.fstat(f.fileno())
    key=(st.st_dev,st.st_ino)
    row=db.execute('SELECT dev,ino,pos,digest FROM checkpoint WHERE id=1').fetchone()
    offset=0
    if row and row[:2]==key and row[2]<=st.st_size and anchor(f,row[2])==row[3]:
        offset=row[2]
    lo=now-720
    f.seek(offset)
    masks=defaultdict(int)
    matches=[]
    labels=[]
    while f.tell()<st.st_size:
        line=f.readline()
        if not line.endswith(b'\n'): break
        offset=f.tell()
        try:
            e=json.loads(line)
            dt=datetime.fromisoformat(e['timestamp'])
            if not dt.tzinfo: continue
            ts=dt.timestamp()
            h=int(ts//3600)
            if not lo<=h<=now: continue
            masks[h]|=1<<int(ts//60%60)
            if e.get('event_type')!='alert': continue
            a=e['alert']
            sid=a['signature_id']
            if type(sid)!=int or not 0<sid<=4294967295: continue
            digest=hashlib.blake2b(line,digest_size=16).digest()
            matches.append((h,digest,sid))
            labels.append((sid,str(a.get('signature','Unknown'))[:160],h))
        except (TypeError,ValueError,AttributeError,KeyError,RecursionError,OSError,OverflowError):
            continue
    state=(*key,offset,anchor(f,offset))
    with db:
        if row!=state:
            db.executemany('INSERT INTO minutes VALUES(?,?) ON CONFLICT(h) DO UPDATE SET mask=mask|excluded.mask',masks.items())
            db.executemany('INSERT OR IGNORE INTO matches VALUES(?,?,?)',matches)
            db.executemany('INSERT INTO labels VALUES(?,?,?) ON CONFLICT(sid) DO UPDATE SET name=excluded.name,last_hour=excluded.last_hour WHERE excluded.last_hour>=labels.last_hour',labels)
            db.execute('INSERT OR REPLACE INTO checkpoint VALUES(1,?,?,?,?)',state)
        db.execute('DELETE FROM matches WHERE h<?',(lo,))
        db.execute('DELETE FROM minutes WHERE h<?',(lo,))
        db.execute('DELETE FROM labels WHERE last_hour<?',(lo,))

def load(db):
    names=dict(db.execute('SELECT sid,name FROM labels'))
    hits=dict(db.execute('SELECT h,count(*) FROM matches GROUP BY h'))
    hours={h:(mask.bit_count(),hits.get(h,0)) for h,mask in db.execute('SELECT h,mask FROM minutes')}
    return names,hours

def follow(root,eve,publish):
    db=None
    f=None
    while True:
        try:
            if db is None:
                db=connect(root/'database'/'history.db')
                publish(*load(db),'Updating saved history')
            now=int(time.time()//3600)
            if f is None: f=eve.open('rb')
            update(db,f,now)
            if not os.path.samestat(os.fstat(f.fileno()),eve.stat()):
                update(db,f,now)
                f.close()
                f=eve.open('rb')
                update(db,f,now)
            publish(*load(db),'')
        except (OSError,sqlite3.Error) as ex:
            print('Chart history:',ex,flush=True)
            publish(None,None,'History unavailable or stale')
            if f is not None: f.close()
            if db is not None: db.close()
            f=db=None
        time.sleep(30)
