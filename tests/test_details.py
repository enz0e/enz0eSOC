import dashboard as d
import tempfile,sqlite3,json,time
from pathlib import Path
from datetime import datetime,timezone
with tempfile.TemporaryDirectory() as tmp:
    d.ROOT=Path(tmp)
    path=d.ROOT/'database'
    path.mkdir()
    h=int(time.time()//3600)-2
    dt=datetime.fromtimestamp(h*3600,timezone.utc).isoformat()
    db=sqlite3.connect(path/'history.db')
    db.executescript('CREATE TABLE minutes(h,mask); CREATE TABLE matches(h,sid); CREATE TABLE labels(sid,name);')
    db.execute('INSERT INTO minutes VALUES(?,?)',(h,(1<<60)-1))
    db.executemany('INSERT INTO matches VALUES(?,1)',[(h,),(h,),(h+1,)])
    db.execute('INSERT INTO labels VALUES(1,"<test>")')
    db.commit()
    db.close()
    assert d.interval(f'/history/{h}/1')==(h,1)
    assert not d.interval(f'/history/{h}/24')
    assert not d.interval('/history/../../etc/1')
    page=d.history((h,1),[])
    assert '2 recorded matches' in page and '&lt;test&gt;' in page and '1/1 usable' in page
    assert 'Incomplete coverage' in d.history((h-3,4),[])
    assert '30 alerts' in d.evidence(dict(hour=dt,evidence=dict(stream=dict(alerts=30,flows=7,elapsed_seconds=1058,to_tcp53=20,from_tcp53=10,dns_labeled=0),rules=[dict(sid=1,rule='sample',hourly_count=6,prior_hourly_median=0,prior_hourly_max=0)])))
    for view,n in enumerate([24,42,30]):
        assert d.charts({},[],view,'').count('href="/history/')==n
print('Interval, evidence and coverage tests passed')
