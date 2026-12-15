import tempfile,json,sqlite3
from pathlib import Path
from contextlib import redirect_stdout
import io
import case_ai as ai
import dashboard as d
with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
    d.ROOT=root=Path(tmp)
    (root/'database').mkdir()
    db=sqlite3.connect(root/'database/cases.db')
    db.executescript("""CREATE TABLE cases(id,hour,state,label,evidence);
    CREATE TABLE stream_groups(id,hour,summary);
    CREATE TABLE decisions(case_id,stamp,state,note);""")
    counts=[6,5,8,38,6,7,8,1,1,3,1,3]
    sids=list(ai.LABELS)
    hour='2026-12-15T19:00:00+00:00'
    for i,n in enumerate(counts,1):
        raw=dict(sid=sids[i-1],current=n,median=0,prior_max=0,flag='increase')
        db.execute('INSERT INTO cases VALUES(?,?,?,?,?)',(i,hour,'open','PRIVATE',json.dumps(raw)))
    g=dict(start_utc=hour,alerts=30,flows=7,to_tcp53=20,from_tcp53=10,dns_labeled=0,duration_s=1058,case_counts={i:counts[i-1] for i in range(5,13)})
    db.execute('INSERT INTO stream_groups VALUES(1,?,?)',(hour,json.dumps(g)))
    db.commit()
    before=db.execute('SELECT * FROM cases').fetchall()
    assert [t[0] for t in ai.tasks(root)]==['G1','C1','C2','C3','C4']
    calls=[]
    def fake(data):
        calls.append(data)
        return dict.fromkeys(ai.FIELDS,'<script>sample</script>')
    ai.process(root,True,1,fake)
    assert calls[0]['stream']['dns_labeled']==0 and 'PRIVATE' not in str(calls)
    try: ai.process(root,True,1,lambda data:{})
    except ValueError: pass
    else: raise AssertionError()
    ai.process(root,True,3,fake)
    ai.process(root,True,5,fake)
    ai.process(root,True,5,fake)
    assert len(calls)==5 and len(list((root/'reports/investigations').glob('*.json')))==5
    assert db.execute('SELECT * FROM cases').fetchall()==before
    assert '&lt;script&gt;' in d.grouped_cases(before,True)[0]
    assert 'AI review · C1' in d.reviewform(before[0])
    assert 'AI review · C5' not in d.reviewform(before[4])
    db.close()
print('Synthetic queue, retry, duplicate, case integrity and rendering tests passed')
