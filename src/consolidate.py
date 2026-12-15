"""enz0eSOC 0.9.3: preview related TCP stream cases. No writes or network calls."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
import argparse, json, sqlite3, sys

SIDS={2210004,2210008,2210010,2210020,2210029,2210030,2210038,2210045}

def preview(lines, cases, start, gap=300):
    counts=Counter()
    flows=defaultdict(list)
    bad=missing=0
    for line in lines:
        try:
            e=json.loads(line)
            if e.get('event_type')!='alert': continue
            sid=e['alert']['signature_id']
            if sid not in cases: continue
            dt=datetime.fromisoformat(e['timestamp'])
            if not dt.tzinfo: raise ValueError
            t=dt.timestamp()
            if not start<=t<start+3600: continue
            counts[sid]+=1
            fid=e.get('flow_id')
            if type(fid)!=int or fid<=0:
                missing+=1
                continue
            flows[fid].append((t,sid,e))
        except (KeyError,TypeError,ValueError,AttributeError,OverflowError,RecursionError):
            bad+=1
    mismatch=[dict(case=i,expected=n,observed=counts[s]) for s,(i,n) in cases.items() if counts[s]!=n]
    buckets=defaultdict(list)
    excluded=Counter()
    for rows in flows.values():
        keys=set()
        ports=set()
        for t,s,e in rows:
            a,b=e.get('src_ip'),e.get('dest_ip')
            p,q=e.get('src_port'),e.get('dest_port')
            if (e.get('proto')!='TCP' or not all(isinstance(x,str) and x for x in (a,b))
                or not all(type(x)==int and 0<x<=65535 for x in (p,q)) or (p==53)==(q==53)):
                keys.add(None)
                continue
            keys.add((a,b) if q==53 else (b,a))
            ports.add(p if q==53 else q)
        if len(keys)!=1 or None in keys or len(ports)!=1:
            excluded['flows']+=1
            excluded['alerts']+=len(rows)
            continue
        buckets[keys.pop()].extend((t,cases[s][0],e['flow_id'],e['dest_port']==53,e.get('app_proto')=='dns') for t,s,e in rows)
    groups=[]
    for pair,events in enumerate(buckets.values(),1):
        batches=[]
        for row in sorted(events):
            if not batches or row[0]-batches[-1][-1][0]>gap: batches.append([])
            batches[-1].append(row)
        for batch in batches:
            times,ids,fids,out,dns=zip(*batch)
            groups.append(dict(pair=pair,start_utc=datetime.fromtimestamp(times[0],timezone.utc).isoformat(),
                duration_s=round(times[-1]-times[0],3),flows=len(set(fids)),alerts=len(ids),
                to_tcp53=sum(out),from_tcp53=len(out)-sum(out),dns_labeled=sum(dns),
                case_counts=dict(sorted(Counter(ids).items()))))
    return dict(selected_cases=len(cases),alerts=sum(counts.values()),flows=len(flows),
        skipped_rows=bad,missing_flow_ids=missing,count_mismatches=mismatch,
        excluded_flows=excluded['flows'],excluded_alerts=excluded['alerts'],
        gap_seconds=gap,groups=groups)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--hour',required=True)
    p.add_argument('--gap',type=int,default=300)
    args=p.parse_args()
    hour=datetime.fromisoformat(args.hour)
    if not hour.tzinfo or hour.timestamp()%3600 or args.gap<0: p.error('Use a timezone-aware hour and nonnegative gap.')
    path=Path.home()/'.local/share/enz0eSOC/database/cases.db'
    db=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)
    cases={s:(i,json.loads(raw)['current']) for i,s,raw in db.execute(
        'SELECT id,sid,evidence FROM cases WHERE hour=?',(hour.astimezone(timezone.utc).isoformat(),)) if s in SIDS}
    db.close()
    if not cases: sys.exit('No matching stream cases for that hour.')
    print(json.dumps(preview(sys.stdin.buffer,cases,hour.timestamp(),args.gap),indent=2))
