#!/usr/bin/env python3
"""Run deterministic CLI checks against an isolated loopback fixture. Python is only needed for this developer test."""
import os, sys, json, socket, tempfile, subprocess, threading, time, pathlib
root = pathlib.Path(__file__).resolve().parent.parent
exe = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else root/'bin/linux-amd64/boo'
with tempfile.TemporaryDirectory() as tmp:
    env={**os.environ,'BOO_HOME':tmp}
    def run(*args, ok=True):
        p=subprocess.run([str(exe),*args],capture_output=True,text=True,env=env,timeout=20)
        assert (p.returncode==0)==ok,(args,p.returncode,p.stderr)
        return p.stdout
    print(run('--version').strip())
    assert '127.0.0.1' in run('-sL','127.0.0.1')
    assert 'DNS only' in run('scope','192.0.2.1','198.51.100.1')
    assert 'Ports per target: 1000 ' in run('127.0.0.1','--plan')
    assert '36' in run('127.0.0.1','--profile','quick','--plan')
    assert 'Ports per target: 10 ' in run('127.0.0.1','--profile','web','--plan')
    assert 'Ports per target: 1 ' in run('127.0.0.1','-p80','--plan')
    run('127.0.0.1','--profile','quick','-p','80',ok=False)
    assert 'Targets: 2' in run('192.0.2.1','198.51.100.1','--plan')
    run('192.0.2.1','-p80',ok=False) # no network probe: no approval
    p=subprocess.run([str(exe),'authorize','192.0.2.1'],input='192.0.2.1\nAUTHORIZE\n',capture_output=True,text=True,env=env,timeout=10)
    assert p.returncode==0,p.stderr
    assert '192.0.2.1' in run('scopes')
    run('revoke','192.0.2.1')
    run('192.0.2.1','-p80',ok=False)
    assert 'Ports per target: 36 ' in run('quick','127.0.0.1','--plan')
    assert 'Ports per target: 10 ' in run('web','127.0.0.1','--plan')
    print('Scope preview, profiles, compact ports and scope limits: PASS')
    run('--unrecognized','127.0.0.1',ok=False)
    run('--allow-public','8.8.8.8',ok=False) # validation only, no packets sent
    opened=socket.socket();opened.bind(('127.0.0.1',0));opened.listen(32)
    op=opened.getsockname()[1]
    shut=socket.socket();shut.bind(('127.0.0.1',0));cp=shut.getsockname()[1];shut.close()
    opened.settimeout(.1);stop=threading.Event()
    def serve():
        while not stop.is_set():
            try:
                c,_=opened.accept()
                with c: c.sendall(b'SSH-2.0-BooSmoke_1.0\r\n')
            except (TimeoutError,OSError): pass
    t=threading.Thread(target=serve,daemon=True);t.start()
    try:
        raw=run('127.0.0.1','-p',f'{op},{cp}','-sV','--save','--format','json','--quiet')
        r=json.loads(raw); assert r['complete'] and r['observed']==2
        obs={p['port']:p for p in r['hosts'][0]['results']}
        assert obs[op]['state']=='open' and obs[op]['service']['name']=='ssh',obs
        assert obs[cp]['state']=='closed',obs
        print(f'TCP ground truth: {op} open (SSH greeting), {cp} closed: PASS')
        a=pathlib.Path(run('history').strip())
        for fmt in ['html','csv','xml','json','text']:
            out=run('report','latest','--format',fmt);assert out
        print('History and all five output formats: PASS')
        assert json.loads(run('diff',str(a),str(a)))==[]
        print('Identical assessment diff: PASS')
        out=pathlib.Path(tmp)/'report.html';run('report','latest','-o',str(out));assert out.exists();run('report','latest','-o',str(out),ok=False)
        print('No-overwrite protection: PASS')
    finally:
        stop.set();opened.close();t.join(1)
print('CLI smoke checks passed.')
