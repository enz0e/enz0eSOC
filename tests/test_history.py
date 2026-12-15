import tempfile
from datetime import datetime,timezone
from pathlib import Path
import json
from soc_history import connect,load,update
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    path=root/'eve.json'
    dbfile=root/'history.db'
    db=connect(dbfile)
    def event(m):
        return (json.dumps(dict(timestamp=datetime.fromtimestamp(3600000+m*60,timezone.utc).isoformat(),event_type='alert',alert=dict(signature_id=1,signature='Sample'))) + '\n').encode()
    path.write_bytes(b''.join(event(m) for m in range(60))+event(60)[:-1])
    def refresh(now=1001):
        with path.open('rb') as f: update(db,f,now)
        return load(db)[1]
    assert refresh()=={1000:(60,60)}
    db.close()
    db=connect(dbfile)
    assert refresh()=={1000:(60,60)}
    with path.open('ab') as f: f.write(b'\n')
    assert refresh()[1001]==(1,1)
    path.rename(root/'old')
    path.write_bytes(event(60)+event(61))
    assert refresh()=={1000:(60,60),1001:(2,2)}
    path.write_bytes(event(62))
    assert refresh()[1001]==(3,3)
    assert refresh(1721)=={1001:(3,3)}
    db.close()
    print('History tests passed')
