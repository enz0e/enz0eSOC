"""enz0eSOC 1.0.0-rc1 | local operator console. Python 3.11+."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from datetime import datetime, timezone
from html import escape
from contextlib import closing
import sqlite3, json, subprocess, shutil

ROOT=Path.home()/'.local/share/enz0eSOC'
PORT=8765
def esc(x): return escape(str(x))
def utc(x): return datetime.fromtimestamp(x,timezone.utc).strftime('%d %b %H:%M') if x else '—'
def read(name,sql):
    path=ROOT/'database'/name
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=2)) as db:
        return db.execute(sql).fetchall()

def service(unit):
    try:
        state=subprocess.run(['systemctl','is-active',unit],capture_output=True,text=True,timeout=2).stdout.strip()
        return esc(state or 'unknown')
    except (OSError,subprocess.TimeoutExpired):
        return 'unknown'

import os, secrets, threading, time
from collections import Counter
from urllib.parse import parse_qs
from zoneinfo import ZoneInfo
from incident_manager import STATES

TZ=ZoneInfo("America/Chicago")
EVE=Path("/var/log/suricata/eve.json")
CSRF=secrets.token_hex(24)
KEY=ROOT/"review.key"
def local(t):
    if not t: return "—"
    if isinstance(t,str): t=datetime.fromisoformat(t).timestamp()
    return datetime.fromtimestamp(t,TZ).strftime("%b %d · %H:%M %Z")

from soc_history import follow
snapshot=({}, {}, "Loading saved history")
def publish(names,hours,status):
    global snapshot
    snapshot=(names,hours,status) if names is not None else (*snapshot[:2],status)
def index():
    follow(ROOT,EVE,publish)

def health():
    def cpu():
        a=list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
        return sum(a),a[3]+a[4]
    try:
        a,b=cpu()
        time.sleep(.15)
        c,d=cpu()
        ram={r.split(':')[0]:int(r.split()[1]) for r in Path('/proc/meminfo').read_text().splitlines()}
        drive=shutil.disk_usage('/')
        values=[('CPU',100*(1-(d-b)/max(1,c-a))),('RAM',100*(1-ram['MemAvailable']/ram['MemTotal'])),('Root disk',100*drive.used/drive.total)]
    except (OSError,ValueError,KeyError): return ''
    try:
        cmd=['nvidia-smi','--query-gpu=utilization.gpu,memory.used,memory.total','--format=csv,noheader,nounits']
        gpu,used,total=map(float,subprocess.check_output(cmd,timeout=2,text=True).splitlines()[0].split(','))
        values.extend([('GPU',gpu),('VRAM',100*used/total)])
    except (OSError,ValueError,IndexError,ZeroDivisionError,subprocess.SubprocessError):
        values.append(('GPU',None))
    return '<section><h2>Host resources</h2><div class="resources">'+''.join(
        f'<div>{k} <b>Unavailable</b></div>' if v is None else
        f'<div>{k} <b>{v:.0f}%</b><meter max="100" value="{v}"></meter></div>' for k,v in values)+'</div></section>'

def charts(hours,counts,week,status):
    now=int(time.time()//3600)
    step=(1,4,24)[week]
    start=now-step*(24,42,30)[week]
    bins=[]
    for h in range(start,now,step):
        data=[hours.get(i,(0,0)) for i in range(h,h+step)]
        bins.append((local(h*3600),sum(n for m,n in data) if all(m>=55 for m,n in data) else None))
    peak=max([1]+[n for _,n in bins if n])
    bars=''
    for j,(t,n) in enumerate(bins):
        label=t+' · '+(f'{n:,} matches' if n is not None else 'Partial or missing')
        bars+=f'<a href="/history/{start+j*step}/{step}" aria-label="{label}" data-tip="{label}"><i class="{"gap" if n is None else ""}" style="height:{100*n/peak if n else 2}%"></i></a>'
    sev=Counter()
    for _,s,n,_ in counts: sev[s if s in (1,2,3) else 0]+=n
    pos=0
    stops=[]
    legend=''
    for s,color in [(1,'#ff8594'),(2,'#ffbf68'),(3,'#45dfc2'),(0,'#889ec7')]:
        end=pos+100*sev[s]/max(1,sum(sev.values()))
        stops.append(f'{color} {pos}% {end}%')
        pos=end
        legend+=f'<div class="line"><span style="color:{color}">● {"Level "+str(s) if s else "Other"}</span> {sev[s]:,}</div>'
    gradient=','.join(stops) if pos else '#283647,#283647'
    return f"""<div class="pair"><section><div class="line"><h2>Alert activity</h2><nav><a class="{'on' if not week else ''}" href="/">24h</a><a class="{'on' if week==1 else ''}" href="/week">7d</a><a class="{'on' if week==2 else ''}" href="/month">30d</a></nav></div>
    <small>{status or ('Completed '+str(step)+'h intervals · select a bar · gray = incomplete')}</small>
    <div class="plot">{bars}</div><div class="line"><small>{bins[0][0]}</small><small>{local(now*3600)}</small></div></section>
    <section><h2>Severity</h2><small>All recorded matches</small><div class="ringrow"><div class="ring" style="background:conic-gradient({gradient})"><b>{sum(sev.values()):,}</b></div><div>{legend}</div></div></section></div>"""

import re

def interval(path):
    match=re.fullmatch(r'/history/([0-9]{1,8})/(1|4|24)',path)
    if match:
        h,step=map(int,match.groups())
        now=int(time.time()//3600)
        if now-720<=h and h+step<=now:
            return h,step

def evidence(r):
    data=r.get('evidence',{})
    if not data.get('rules'): return ''
    hour=int(datetime.fromisoformat(r['hour']).timestamp()//3600)
    out='<h2>Saved evidence</h2>'
    if interval(f'/history/{hour}/1'):
        out+=f'<a href="/history/{hour}/1">Explore {local(hour*3600)} →</a>'
    if 'stream' in data:
        s=data['stream']
        out+=f"""<p><b>{int(s['alerts'])} alerts · {int(s['flows'])} flows</b> · {float(s['elapsed_seconds']):,.1f} seconds<br>
        {int(s['to_tcp53'])} to TCP/53 · {int(s['from_tcp53'])} from TCP/53 · {int(s['dns_labeled'])} labeled DNS</p>"""
    rows=[f"""<tr><td>{int(x['sid'])}</td><td>{esc(x['rule'])}</td><td>{int(x['hourly_count'])}</td>
        <td>{float(x['prior_hourly_median']):g}</td><td>{int(x['prior_hourly_max'])}</td></tr>""" for x in data['rules']]
    return out+table(['SID','Rule','Hour','Prior median','Prior max'],rows)+'<p><b>Model assessment · unverified</b></p>'

def history(span,cases):
    h,step=span
    end=h+step
    back={1:'/',4:'/week',24:'/month'}[step]
    nav=f'<a href="{back}">← Chart</a>'
    for x,label in [(h-step,'Earlier'),(end,'Later')]:
        link=f'/history/{x}/{step}'
        if interval(link): nav+=f'<a href="{link}">{label}</a>'
    out=f'<section><nav>{nav}</nav><h2>{local(h*3600)} to {local(end*3600)}</h2>'
    try:
        with closing(sqlite3.connect((ROOT/'database/history.db').as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            mins={k:mask.bit_count() for k,mask in db.execute('SELECT h,mask FROM minutes WHERE h>=? AND h<?',(h,end))}
            rows=db.execute("""SELECT m.h,m.sid,l.name,count(*) FROM matches m LEFT JOIN labels l ON m.sid=l.sid
                WHERE m.h>=? AND m.h<? GROUP BY m.h,m.sid""",(h,end)).fetchall()
    except sqlite3.Error:
        return out+'History unavailable. Check Health and retry.</section>'
    totals=Counter()
    rules=Counter()
    names={}
    for k,sid,name,n in rows:
        totals[k]+=n
        rules[sid]+=n
        names[sid]=name or 'Unknown'
    usable=sum(n>=55 for n in mins.values())
    out+=f'<p><b>{sum(totals.values()):,} recorded matches</b> · {len(rules)} signatures · {usable}/{step} usable hours</p>'
    if usable<step: out+='<mark>Incomplete coverage</mark><p>Missing minutes may hide activity. Counts include partial hours.</p>'
    if step==1: out+=f'<small>{mins.get(h,0)} of 60 minutes with EVE records</small>'
    out+='</section>'
    selected=[row for row in cases if h<=datetime.fromisoformat(row[1]).timestamp()//3600<end]
    if selected:
        out+=grouped_cases(selected,False)[0]
        out+='<section><h2>Cases in this interval</h2>'+''.join(
            f'<p><a href="/cases#case{i}">#{i} · {esc(label)}</a> <mark>{esc(state)}</mark></p>'+suggestion(f'C{i}')
            for i,_,state,label,_ in selected)+'</section>'
    if rules:
        out+='<section><h2>Recorded signatures</h2>'+table(['SID','Latest rule label','Matches'],[
            f'<tr><td>{sid:d}</td><td>{esc(names[sid])}</td><td>{n:,}</td></tr>' for sid,n in rules.most_common()])+'</section>'
    if step>1:
        out+='<section><h2>Inspect an hour</h2>'+table(['Hour start','Active minutes','Recorded matches'],[
            f'<tr><td><a href="/history/{k}/1">{local(k*3600)}</a></td><td>{mins.get(k,0)}/60</td><td>{totals[k] if k in mins else "—"}</td></tr>'
            for k in range(h,end)])+'</section>'
    return out

def suggestion(ref):
    path=ROOT/'reports/investigations'/(ref+'.json')
    if not path.exists(): return ''
    try:
        r=json.loads(path.read_text())
        text=''.join(f'<p><b>{esc(k.replace("_"," ").capitalize())}</b><br>{esc(v)}</p>' for k,v in r['unverified_ai_review'].items())
        return f'<details><summary>AI review · {esc(ref)} · unverified</summary><small>{local(r["created_utc"])} · {esc(r["model"])}</small>{evidence(r)}{text}</details>'
    except (ValueError,AttributeError,KeyError,TypeError,OSError):
        return '<small>Review unavailable</small>'

def reviewform(row):
    i,h,state,label,raw=row
    evidence=json.loads(raw)
    opts=''.join(f'<option {"selected" if s==state else ""}>{s}</option>' for s in STATES)
    return f"""<section id="case{i}"><h2>#{i} · {esc(label)}</h2><small>{local(h)} · SID {int(evidence['sid'])} · {esc(evidence.get('flag','review'))}</small>
    <p>{int(evidence['current'])} matches · median {esc(evidence['median'])} · previous high {esc(evidence['prior_max'])}</p>
    {suggestion(f'C{i}')}
    <form method="post" action="/review"><input type="hidden" name="token" value="{CSRF}"><input type="hidden" name="id" value="{i}">
    <input type="hidden" name="previous" value="{esc(state)}"><label>Status <select name="state">{opts}</select></label>
    <label>Analyst note<textarea required maxlength="2000" name="note"></textarea></label>
    <label>Review key <input type="password" name="key" autocomplete="off" required></label> <button>Save review</button></form></section>"""

def decide(fields):
    if fields['token']!=CSRF or not secrets.compare_digest(fields['key'].encode(),KEY.read_bytes().strip()):
        return 403
    i=int(fields['id'])
    note=fields['note'].strip()
    state=fields['state']
    if not note or len(note)>2000 or state not in STATES: return 400
    with closing(sqlite3.connect((ROOT/'database/cases.db').as_uri()+'?mode=rw',uri=True)) as db:
        with db:
            if not db.execute("UPDATE cases SET state=? WHERE id=? AND state=?",(state,i,fields['previous'])).rowcount:
                return 409
            db.execute("INSERT INTO decisions(case_id,stamp,state,note) VALUES(?,?,?,?)",(i,datetime.now(timezone.utc).isoformat(),state,note))
    return 303
CSS="""
*{box-sizing:border-box}body{background:#0a1018;color:#ecf2fa;font:15px/1.5 system-ui;margin:0}
main{max-width:1200px;margin:auto;padding:32px 4%}header,nav,.line{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap}
header{border-bottom:1px solid #273342;padding-bottom:20px;font-size:22px;font-weight:750}
b,a:hover,.on{color:#65e4c4}a{color:#acbdd2;text-decoration:none;font-size:14px;padding:6px}
small,footer{color:#a1b2c8;font:13px/1.6 monospace}h1{font-size:30px;letter-spacing:-1px;margin:28px 0 15px}
h2{font-size:18px;margin:0 0 14px}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}
section{background:#111d2b;border:1px solid #263448;border-radius:14px;padding:20px;overflow:auto;margin-bottom:18px}
strong{display:block;font-size:30px;font-weight:600;font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse;font-size:14px;text-align:left}td,th{padding:12px 9px;border-top:1px solid #253246}
th{color:#9eb2cb;font-weight:500}td:first-child{color:#a2caff;font-family:monospace}
mark{background:#392e20;color:#ffd089;padding:3px 9px;border-radius:7px}
meter{width:100%;height:16px}meter::-webkit-meter-optimum-value{background:#54cbb7}
meter::-webkit-meter-bar{background:#24364a;border:0}p{max-width:85ch;overflow-wrap:anywhere}
@media(max-width:740px){.grid{grid-template-columns:repeat(2,1fr);gap:8px}section{padding:12px}strong{font-size:24px}}
"""
def table(head,rows):
    return '<table><tr>'+''.join('<th>'+x+'</th>' for x in head)+'</tr>'+''.join(rows)+'</table>'

CSS+="""
body{background:radial-gradient(ellipse at top left,#102733,#090f19 54%);min-height:100vh}
main{max-width:1380px}section{background:#101b29;box-shadow:0 8px 22px #05091040}
header{padding-bottom:15px}.on,button{background:#143c3c;color:#6af2cf;border-radius:8px}
a,button{padding:8px 12px}button,textarea,input,select{font:inherit;border:1px solid #35515f;border-radius:8px;padding:9px}
button{cursor:pointer}textarea,input,select{background:#0c1421;color:white}textarea{width:100%;display:block}label{display:block;margin:12px 0}
.grid section{background:linear-gradient(125deg,#152336,#101b29);border-top:2px solid #45dfc2}
.grid section:nth-child(2){border-top-color:#80aeff}.grid section:nth-child(3){border-top-color:#ffbf68}.grid section:last-child{border-top-color:#b39afa}
.pair{display:grid;grid-template-columns:minmax(0,1.9fr) minmax(300px,1fr);gap:16px}
.plot{display:flex;height:146px;position:relative;gap:3px;padding-top:30px;background:repeating-linear-gradient(0deg,#253449 0 1px,transparent 1px 29px);margin:8px 0}
.plot a{padding:0;flex:1;display:flex;align-items:end}.plot i{width:100%;background:linear-gradient(#55f0ce,#23869b);border-radius:4px 4px 0 0;min-height:3px}
.plot .gap{background:#65718a;min-height:9px}.plot a:is(:hover,:focus) i{background:#ffbf68}
.plot a:is(:hover,:focus):before{content:attr(data-tip);position:absolute;top:0;left:0;background:#152336;color:#fff;font:12px monospace;padding:5px;pointer-events:none}
.ringrow,.resources{display:flex;align-items:center;justify-content:space-around;gap:14px;flex-wrap:wrap;margin:22px 0 0}
.ring{display:grid;place-items:center;width:130px;height:130px;border-radius:50%}.ring b{background:#101b29;width:100px;text-align:center;line-height:100px;border-radius:50%;font-size:20px;color:white}
.ringrow .line{font-size:13px;margin:6px 0}.resources div{flex:1;min-width:110px}
td a{padding:0;color:#9ac8ff}.live{color:#66ebbf}h2{margin:0 0 8px}
@media(max-width:900px){.pair{display:block}nav{gap:4px}a{padding:7px}main{padding:15px 3%}.plot{gap:2px}}
"""
def grouped_cases(cases,overview):
    if not read("cases.db","SELECT name FROM sqlite_master WHERE type='table' AND name='stream_groups'"):
        return "",set()
    records={i:(hour,state,json.loads(raw)["current"]) for i,hour,state,label,raw in cases}
    html=""
    grouped=set()
    for gid,hour,raw in read("cases.db","SELECT id,hour,summary FROM stream_groups ORDER BY hour DESC"):
        g=json.loads(raw)
        ids={int(k):v for k,v in g["case_counts"].items()}
        if any(i not in records or records[i][0]!=hour or records[i][2]!=n for i,n in ids.items()):
            continue
        active=sum(records[i][1] in ("open","investigating","suspicious") for i in ids)
        if overview and not active: continue
        grouped.update(ids)
        mins,secs=divmod(int(g['duration_s']),60)
        links="".join(f'<a href="/cases#case{i}">#{i} · {esc(records[i][1])} · {int(ids[i])} hits</a> ' for i in sorted(ids))
        html+=f"""<section><div class="line"><h2>G{int(gid)} · TCP stream anomalies</h2><mark>{active} of {len(ids)} active</mark></div>
        <small>{local(g['start_utc'])} · {mins}m {secs}s · one endpoint pair</small>
        <p><b>{int(g['alerts'])} alerts</b> across {int(g['flows'])} flows · {int(g['to_tcp53'])} to TCP/53 · {int(g['from_tcp53'])} from TCP/53</p>
        <p>DNS label on {int(g['dns_labeled'])} alerts. Grouping uses endpoints and timing. Cause unverified.</p>
        {suggestion(f'G{gid}')}
        <details><summary>Review {len(ids)} linked cases</summary><nav>{links}</nav></details></section>"""
    return html,grouped


def page(route):
    names,hours,status=snapshot
    week={'/week':1,'/month':2}.get(route,0)
    if week: route='/'
    monitor=service('enz0esoc.service')
    badge='<b class="live">● Monitor active</b>' if monitor=='active' else 'Monitor '+monitor

    counts=read('monitor.db','SELECT sid,severity,hits,latest FROM counts ORDER BY hits DESC')
    cases=read('cases.db','SELECT id,hour,state,label,evidence FROM cases ORDER BY hour DESC,id DESC')
    reports=sorted((ROOT/'reports/triage').glob('*.json'),key=lambda p:p.stat().st_mtime,reverse=True)
    investigations=sorted((ROOT/'reports/investigations').glob('*.json'),key=lambda p:p.stat().st_mtime,reverse=True)
    active=sum(c[2] in ('open','investigating','suspicious') for c in cases)
    links={'/':'Overview','/cases':'Cases','/reports':'AI reviews','/health':'Health'}
    nav=''.join(f'<a class="{"on" if path==route else ""}" href="{path}">{label}</a>' for path,label in links.items())
    span=interval(route)
    if span: links[route]='Activity details'
    refresh='<meta http-equiv="refresh" content="30">' if route in ('/','/health') else ''
    html=f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">{refresh}
    <title>enz0eSOC · {links[route]}</title><style>{CSS}</style><main><header><div>enz0e<b>SOC</b></div><nav>{nav}<form method="post" action="/logout"><input type="hidden" name="token" value="{CSRF}"><button>Sign out</button></form></nav></header>
    <div class="line"><h1>{links[route]}</h1><small>{local(time.time())} · {badge}</small></div>"""
    if span: html+=history(span,cases)
    if route=='/':
        cards=[('Total matches',sum(r[2] for r in counts)),('Unique SIDs',len(set(r[0] for r in counts))),('Active cases',active),('AI reports',len(reports)+len(investigations))]
        html+='<div class="grid">'+''.join(f'<section><small>{k}</small><strong>{v:,}</strong></section>' for k,v in cards)+'</div>'
        html+=charts(hours,counts,week,status)
    if route in ('/','/cases'):
        panels,grouped=grouped_cases(cases,route=='/')
        html+=panels
        rows=[]
        for i,h,state,label,raw in cases:
            if route=='/' and i in grouped: continue
            if route=='/' and state not in ('open','investigating','suspicious'): continue
            e=json.loads(raw)
            rows.append(f'<tr><td><a href="/cases#case{i}">#{i}</a></td><td><a href="/cases#case{i}">{esc(label)}</a><br><small>SID {esc(e["sid"])} · {local(h)}</small></td><td>{esc(e["current"])}</td><td>{esc(e["median"])}</td><td>{esc(e["prior_max"])}</td><td><mark>{esc(state)}</mark></td></tr>')
        html+='<section><h2>'+('Ungrouped active cases' if route=='/' else 'All cases')+'</h2>'
        html+=table(['Case','Rule and hour','Matches','Median','Prior max','Status'],rows[:5] if route=='/' else rows) if rows else 'No cases to display.'
        html+='</section>'
        if route=='/cases':
            html+=''.join(reviewform(row) for row in cases)
            html+='<section><h2>Decision history</h2>'
            for i,t,s,n in read('cases.db','SELECT case_id,stamp,state,note FROM decisions ORDER BY rowid DESC'):
                html+=f'<p>#{i} · {local(t)} · {esc(s)}<br>{esc(n)}</p>'
            html+='</section>'
    if route=='/':
        html+='<section><h2>Top rules by cumulative matches</h2>'
        html+=table(['Signature','Severity','Relative volume','Matches','Last seen CT'],[
            f'<tr><td>{sid:d}<br><small>{esc(names.get(sid,'Label unavailable'))}</small></td><td>{sev or "—"}</td><td><meter max="{max(counts[0][2],1):d}" value="{hits:d}"></meter></td><td>{hits:,}</td><td>{local(t)}</td></tr>' for sid,sev,hits,t in counts[:10]])
        html+='</section>'
    if route=='/reports':
        html+='<h2>Investigation reviews</h2><p>Latest 20 · Suggestions only. Review the evidence before changing a case.</p>'
        if not investigations: html+='<section>No investigation reports yet.</section>'
        for path in investigations[:20]:
            html+='<section>'+suggestion(path.stem)+'</section>'
        html+='<h2>Rule reviews</h2><small>Latest 20 local reports</small>' 
        for p in reports[:20]:
            try:
                r=json.loads(p.read_text())
                block=f'<section><h2>SID {esc(r["evidence"]["sid"])} · {esc(r["model"])}</h2><small>{local(r["created_utc"])}</small>'
                for k,v in r['unverified_ai_review'].items():
                    block+=f'<p><b>{esc(k.replace("_"," ").capitalize())}</b><br>{esc(v)}</p>'
                html+=block+'</section>'
            except (ValueError,OSError,AttributeError,KeyError,TypeError):
                html+='<section>Unreadable report</section>'
    if route=='/health':
        html+=health()
        usable=sum(m>=55 and h<int(time.time()//3600) for h,(m,n) in hours.items())
        html+=f'<section><h2>Chart history</h2><b>{usable} of 720 completed hours usable</b><p>Each usable hour has EVE activity in at least 55 minutes. Missing periods appear in gray.</p><small>{esc(status or "30-day rolling retention")}</small></section>' 
        disk=shutil.disk_usage('/')
        metrics=[('Monitoring service',service('enz0esoc.service')),('AI timer',service('enz0esoc-ai.timer')),('Root disk free',f'{disk.free/2**30:.1f} GiB'),('Latest alert CT',local(max((r[3] or 0 for r in counts),default=0)))]
        for bad,missing in read('monitor.db','SELECT malformed,missing_time FROM cursor_state'):
            metrics.extend([('Malformed rows',bad),('Missing timestamps',missing)])
        html+='<section>'+''.join(f'<p class="line">{k}<b>{v}</b></p>' for k,v in metrics)+'</section>'
    return html+'<footer>v1.0.0-rc1 · Overview and health refresh every 30 seconds. Cases update after a scan.</footer></main></html>'

from http.cookies import SimpleCookie,CookieError
from collections import deque
LOGIN=ROOT/'dashboard.key'
TTL=8*3600
sessions={}
attempts=deque()
guard=threading.Lock()

def provision(path,minimum=30):
    if not path.exists():
        with path.open('x') as f:
            os.fchmod(f.fileno(),0o600)
            f.write(secrets.token_urlsafe(24)+'\n')
    if path.is_symlink() or path.stat().st_mode&0o077 or len(path.read_bytes().strip())<minimum:
        raise RuntimeError('Check private key permissions and length: '+str(path))

def login(key):
    with guard:
        now=time.monotonic()
        while attempts and attempts[0]<=now-60: attempts.popleft()
        if len(attempts)>=6: return 429,None
        expected=LOGIN.read_bytes().strip()
        if len(expected)<30 or not secrets.compare_digest(key.encode(),expected):
            attempts.append(now)
            return 403,None
        attempts.clear()
        for sid in list(sessions):
            if sessions[sid]<=now: del sessions[sid]
        if len(sessions)>=12: sessions.pop(next(iter(sessions)))
        sid=secrets.token_urlsafe(32)
        sessions[sid]=now+TTL
        return 303,sid

class Handler(BaseHTTPRequestHandler):
    timeout=10

    def end_headers(self):
        self.send_header("Cache-Control","no-store")
        self.send_header("Referrer-Policy","same-origin")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        super().end_headers()

    def session(self):
        try:
            jar=SimpleCookie(self.headers.get('Cookie',''))
            sid=jar['enz0eSOC097'].value
        except (CookieError,KeyError): return None
        with guard:
            if sessions.get(sid,0)>time.monotonic(): return sid
            sessions.pop(sid,None)

    def redirect(self,path,sid=None):
        self.send_response(303)
        if sid is not None:
            self.send_header('Set-Cookie',f'enz0eSOC097={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age={TTL if sid else 0}')
        self.send_header('Location',path)
        self.end_headers()

    def html(self,body):
        self.send_response(200)
        self.send_header('Content-Type','text/html; charset=utf-8')
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.headers.get('Host') not in (f'127.0.0.1:{PORT}',f'localhost:{PORT}'):
            return self.send_error(403)
        if self.path=='/login':
            return self.html(f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
            <title>Sign in · enz0eSOC</title><style>{CSS}</style><main style="max-width:510px;margin:9vh auto">
            <header>enz0e<b>SOC</b></header><h1>Sign in</h1><section>
            <form method="post" action="/login"><label>Dashboard key<input style="width:100%;margin-top:10px" type="password" name="key" required autofocus autocomplete="off"></label>
            <button>Open dashboard →</button></form><p><small>Private console · Session expires after 8 hours.</small></p></section></main></html>""".encode())
        if not self.session(): return self.redirect('/login')
        if self.path not in ('/month','/week','/','/cases','/reports','/health') and not interval(self.path):
            return self.send_error(404)
        try: self.html(page(self.path).encode())
        except (sqlite3.Error,OSError,ValueError,TypeError,KeyError):
            return self.send_error(503,'Check local data files')

    def do_POST(self):
        host=self.headers.get('Host')
        if (self.path not in ('/login','/logout','/review') or host not in (f'127.0.0.1:{PORT}',f'localhost:{PORT}')
            or self.headers.get('Origin')!='http://'+host or self.headers.get_content_type()!='application/x-www-form-urlencoded'):
            return self.send_error(403)
        try:
            size=int(self.headers.get("Content-Length","0"))
            if not 0<size<=32000: return self.send_error(400)
            fields={k:v[0] for k,v in parse_qs(self.rfile.read(size).decode(),max_num_fields=8).items()}
            if self.path=='/login':
                code,sid=login(fields['key'])
                if code==429: return self.send_error(429,'Wait one minute before retrying')
                if code!=303: return self.send_error(403,'Invalid dashboard key')
                return self.redirect('/',sid)
            sid=self.session()
            if not sid or fields.get('token')!=CSRF: return self.send_error(403)
            if self.path=='/logout':
                with guard: sessions.pop(sid,None)
                return self.redirect('/login','')
            code=decide(fields)
        except (ValueError,KeyError,OverflowError): return self.send_error(400)
        except (OSError,sqlite3.Error): return self.send_error(503)
        if code!=303: return self.send_error(code)
        return self.redirect("/cases#case"+str(int(fields["id"])))

if __name__=='__main__':
    os.umask(0o077)
    ROOT.mkdir(parents=True,exist_ok=True)
    provision(LOGIN)
    provision(KEY,minimum=27)
    threading.Thread(target=index,daemon=True).start()
    with ThreadingHTTPServer(('127.0.0.1',PORT),Handler) as server:
        print('enz0eSOC listening at http://127.0.0.1:8765',flush=True)
        try: server.serve_forever()
        except KeyboardInterrupt: pass
