import dashboard as d,sqlite3,tempfile,json
from datetime import datetime,timezone
import incident_manager as im
tmp=tempfile.TemporaryDirectory()
d.ROOT=d.Path(tmp.name)
(d.ROOT/'database').mkdir()
db=sqlite3.connect(d.ROOT/'database/cases.db')
db.executescript("create table cases(id integer primary key,hour,sid,label,evidence,state default 'open',unique(hour,sid));create table decisions(case_id,stamp,state,note);")
db.execute("insert into cases(id,hour,sid,label,evidence) values(4,'old',0,'sample','{\"current\":0}')")
db.commit()
def events():
 for m in range(49*60):
  t=datetime.fromtimestamp(m*60,timezone.utc).isoformat()
  yield json.dumps(dict(timestamp=t,event_type='stats')).encode()
 for i,s in enumerate([2210004]*6+[2210008]*7+[2210010]*8+[2210020,2210029]+[2210030]*3+[2210038]+[2210045]*3):
  yield json.dumps(dict(timestamp=datetime.fromtimestamp(48*3600+1400+i*36,timezone.utc).isoformat(),event_type='alert',alert=dict(signature_id=s,signature='test'),src_ip='A',dest_ip='B',src_port=40000,dest_port=53,proto='TCP',flow_id=i%7+1)).encode()
for i in range(2):
 im.scan(db,events(),49*3600)
 db.execute("update cases set state='investigating' where id=5")
 db.commit()
assert db.execute('select count(*) from stream_groups').fetchone()==(1,)
html,ids=d.grouped_cases(db.execute('select id,hour,state,label,evidence from cases'),True)
assert ids==set(range(5,13)) and '30 alerts' in html and 'investigating' in html

db.close()
tmp.cleanup()
