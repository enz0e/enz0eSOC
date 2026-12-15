import tempfile,json,sqlite3,subprocess,sys,os
from pathlib import Path
from datetime import datetime,timezone
import monitor,cadence,correlator,classifier,alert_analyzer
def line(s,t):
    return (json.dumps(dict(event_type='alert',timestamp=datetime.fromtimestamp(t,timezone.utc).isoformat(),
        alert=dict(signature_id=s,signature='example',severity=3)))+'\n').encode()
events=[line(2200000,0),line(2027757,1),line(2027757,300),line(2200000,300),line(2027757,599),line(2200000,600)]
assert cadence.measure(events)['intervals']==2
assert correlator.compare(events)['within_seconds'][1]['bursts']==1
assert classifier.summarize(events)['matches']==6
assert sum(alert_analyzer.scan(events)[0].values())==6
with tempfile.TemporaryDirectory() as tmp:
    p=Path(tmp)/'sample'
    p.write_bytes(b''.join(events)+b'bad\n'+line(2200000,900)[:-1])
    db=monitor.connect(Path(tmp)/'state.db')
    def count():
        with p.open('rb') as f:
            while monitor.batch(db,f,'test',0): pass
        return db.execute('SELECT sum(hits) FROM counts').fetchone()[0]
    assert count()==count()==6
    with p.open('ab') as f: f.write(b'\n')
    assert count()==7
    assert db.execute('SELECT malformed FROM cursor_state').fetchone()[0]==1
    db.close()
    env=dict(os.environ,HOME=tmp)
    for script,args in [('incident_manager',['list']),('case_ai',[]),('ai_triage',['--prowlarr-domain','example.invalid'])]:
        subprocess.run([sys.executable,'src/'+script+'.py',*args],env=env,input=b''.join(events),check=True)
print('Pipeline tests passed')
