import dashboard as d
d.Handler.log_message=lambda *args: None
import tempfile,threading
from pathlib import Path
from http.client import HTTPConnection
from urllib.parse import urlencode

with tempfile.TemporaryDirectory() as tmp:
    d.LOGIN=Path(tmp)/'dashboard.key'
    d.provision(d.LOGIN)
    assert d.LOGIN.stat().st_mode&0o777==0o600
    review=Path(tmp)/'review.key'
    review.write_text('x'*27)
    review.chmod(0o600)
    d.provision(review,minimum=27)
    review.chmod(0o644)
    try: d.provision(review,minimum=27)
    except RuntimeError: pass
    else: raise AssertionError('Broad permissions accepted')
    d.page=lambda p:'private'+p
    with d.ThreadingHTTPServer(('127.0.0.1',0),d.Handler) as server:
        d.PORT=server.server_port
        threading.Thread(target=server.serve_forever,daemon=True).start()
        origin=f'http://127.0.0.1:{d.PORT}'
        def request(path,cookie='',data=None,site=origin):
            c=HTTPConnection('127.0.0.1',d.PORT,timeout=3)
            c.request('GET' if data is None else 'POST',path,None if data is None else urlencode(data),
                      {'Cookie':cookie,'Origin':site,'Content-Type':'application/x-www-form-urlencoded'})
            r=c.getresponse()
            result=r.status,r.getheader('Set-Cookie','').split(';')[0],r.read()
            c.close()
            return result
        key={'key':d.LOGIN.read_text().strip()}
        for path in ['/','/health','/reports','/cases','/month','/week','/history/1/1']:
            assert request(path)[0]==303
        assert request('/login')[0]==200
        assert request('/login',data=key,site='http://invalid')[0]==403
        assert request('/login',data={'key':'invalid'})[0]==403
        _,cookie,_=request('/login',data=key)
        assert request('/',cookie)[2]==b'private/'
        assert request('/review',data={'token':d.CSRF})[0]==403
        assert request('/logout',cookie,{'token':d.CSRF})[0]==303
        assert request('/reports',cookie)[0]==303
        _,cookie,_=request('/login',data=key)
        d.sessions[cookie.split('=')[1]]=0
        assert request('/cases',cookie)[0]==303
        for i in range(6): assert request('/login',data={'key':'invalid'})[0]==403
        assert request('/login',data=key)[0]==429
        server.shutdown()
print('Authentication tests passed')
