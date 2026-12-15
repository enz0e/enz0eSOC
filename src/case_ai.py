"""enz0eSOC local review queue. No case writes. Default is a private preview."""
import argparse, fcntl, json, os, sqlite3, tempfile
from datetime import datetime, timezone
from pathlib import Path
from http.client import HTTPConnection, HTTPException
from contextlib import closing

ROOT=Path.home()/'.local/share/enz0eSOC'
MODEL='qwen3.5:9b'
FIELDS=('interpretation','benign_alternative','missing_evidence','next_check')
ACTIVE=('open','investigating','suspicious')
# Only fixed descriptions and numeric fields go to the model.
LABELS={2027867:'DNS query for a .life domain',2071637:'DNS query associated with Tailscale control traffic',
        2047702:'DNS lookup for an external IP lookup service',2200121:'Unrecognized Ethernet type',
        2210004:'SYN ACK retransmission with differing acknowledgment',2210008:'SYN retransmission with differing sequence',
        2210010:'Unexpected sequence and acknowledgment during handshake',2210020:'TCP packet outside established window',
        2210029:'Unexpected acknowledgment on established stream',2210030:'TCP FIN invalid acknowledgment',
        2210038:'TCP FIN outside window',2210045:'Invalid TCP acknowledgment',
        2200000:'IPv4 packet too small',2027757:'DNS query for a .to domain'}

def tasks(root):
    path=root/'database/cases.db'
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        cases={i:(h,state,json.loads(raw)) for i,h,state,raw in db.execute(
            'SELECT id,hour,state,evidence FROM cases ORDER BY hour,id')}
        groups=[]
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stream_groups'").fetchone():
            groups=db.execute('SELECT id,hour,summary FROM stream_groups ORDER BY hour,id').fetchall()
    def info(i):
        raw=cases[i][2]
        sid=int(raw['sid'])
        return dict(sid=sid,rule=LABELS.get(sid,'Unknown rule. Interpret counts only.'),
                    hourly_count=int(raw['current']),prior_hourly_median=float(raw['median']),
                    prior_hourly_max=int(raw['prior_max']))
    used=set()
    work=[]
    for gid,h,raw in groups:
        g=json.loads(raw)
        ids=sorted(map(int,g['case_counts']))
        if not ids or any(i not in cases or cases[i][0]!=h or info(i)['hourly_count']!=g['case_counts'][str(i)] for i in ids):
            continue
        used.update(ids)
        if not any(cases[i][1] in ACTIVE for i in ids): continue
        metrics={k:int(g[k]) for k in ('alerts','flows','to_tcp53','from_tcp53','dns_labeled')}
        metrics['elapsed_seconds']=round(float(g['duration_s']),3)
        work.append((f'G{gid}',h,ids,dict(stream=metrics,rules=[info(i) for i in ids])))
    for i,(h,state,raw) in cases.items():
        if i not in used and state in ACTIVE:
            work.append((f'C{i}',h,[i],dict(rules=[info(i)])))
    return sorted(work,key=lambda task:task[1])

def ask(evidence):
    prompt=("Review these Suricata observations as unverified evidence. One short sentence for each field. "
            "Compare hourly counts with their historical hourly median and maximum. A zero median is not proof of novelty. "
            "Multiple rules can describe one flow. TCP port 53 alone cannot identify DNS. Zero DNS labels leaves the app unknown. "
            "Do not infer identities, compromise, cause, or intent. Suggest one read-only local verification, no commands. "
            "Do not recommend blocking or changes. Evidence "+json.dumps(evidence,allow_nan=False))
    schema=dict(type='object',properties={k:dict(type='string') for k in FIELDS},required=list(FIELDS),additionalProperties=False)
    body=dict(model=MODEL,prompt=prompt,format=schema,stream=False,think=False,
              options=dict(temperature=0,num_ctx=4096,num_predict=400))
    with closing(HTTPConnection('127.0.0.1',11434,timeout=90)) as conn:
        conn.request('POST','/api/generate',json.dumps(body),{'Content-Type':'application/json'})
        res=conn.getresponse()
        if res.status!=200: raise ValueError('Ollama HTTP '+str(res.status))
        payload=json.loads(res.read(131072))
    if not payload.get('done') or payload.get('done_reason')=='length': raise ValueError('Incomplete response')
    return json.loads(payload['response'])

def process(root,run=False,limit=5,generate=ask):
    folder=root/'reports'/'investigations'
    queue=[t for t in tasks(root) if not (folder/(t[0]+'.json')).exists()]
    print(f'{len(queue)} pending reviews, batch limit {limit}',flush=True)
    for ref,h,ids,data in queue[:limit]:
        print(ref,'cases',ids,flush=True)
        if not run:
            print(json.dumps(data))
            continue
        answer=generate(data)
        if not isinstance(answer,dict) or set(answer)!=set(FIELDS) or not all(
            isinstance(v,str) and v.strip() and len(v)<=2000 for v in answer.values()):
            raise ValueError('Invalid model output')
        report=dict(ref=ref,hour=h,cases=ids,model=MODEL,created_utc=datetime.now(timezone.utc).isoformat(),
                    evidence=data,unverified_ai_review=answer)
        folder.mkdir(parents=True,exist_ok=True,mode=0o700)
        with tempfile.NamedTemporaryFile('w',dir=folder,delete=False) as f:
            json.dump(report,f,indent=2)
        os.replace(f.name,folder/(ref+'.json'))
        print('Saved',ref,flush=True)

def batch(limit=3):
    try:
        process(ROOT,True,limit)
        return 0
    except (OSError,HTTPException,ValueError,TypeError,KeyError,AttributeError,sqlite3.Error) as exc:
        print('Case review stopped. Pending items retained.',type(exc).__name__,str(exc)[:100])
        return 1

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run',action='store_true')
    p.add_argument('--limit',type=int,choices=range(1,11),default=5)
    args=p.parse_args()
    if not args.run: process(ROOT,False,args.limit)
    else:
        os.umask(0o077)
        folder=ROOT/'reports/triage'
        folder.mkdir(parents=True,exist_ok=True)
        with (folder/'.lock').open('a') as lock:
            try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError: raise SystemExit('AI review already running')
            raise SystemExit(batch(args.limit))
