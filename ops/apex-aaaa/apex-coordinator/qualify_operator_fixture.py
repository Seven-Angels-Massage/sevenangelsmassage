"""One-shot shadow operator qualification; no provider clients or real keys.
Use only with separately enrolled temporary test-only credentials.
"""
import getpass, hashlib, hmac, http.client, json, secrets, time
from copy import deepcopy
from statistics import median
HOST='sam-apex-coordinator-shadow.sevenangelsmassage.workers.dev'
PATH='/v1/apex-writer'
ADMIN='/v1/operator-fixture-admin'
HANDOFF='/v1/operator-fixture-handoff'
H=lambda s:s*64
ROLE=('actions','northflank','approval','verification','fixture')
keys={r:getpass.getpass(r+' temporary key: ') for r in ROLE}
assert len(set(keys.values()))==5 and all(len(k)==64 and len(bytes.fromhex(k))==32 for k in keys.values())
conn=http.client.HTTPSConnection(HOST,timeout=8)
samples=[]
def mac(role,raw):return hmac.new(bytes.fromhex(keys[role]),raw,hashlib.sha256).hexdigest()
def transfer(path,body,headers,expected,label):
    begin=time.monotonic()
    try:
        conn.request('POST',path,body,headers);reply=conn.getresponse();raw=reply.read(160*1024+1)
        assert len(raw)<=160*1024
        data=json.loads(raw)
    except Exception:raise RuntimeError('transport unconfirmed') from None
    elapsed=round((time.monotonic()-begin)*1000,3)
    if reply.status!=expected:raise AssertionError(f'{label} expected {expected}, observed {reply.status}')
    if expected==200:samples.append(elapsed)
    return data
def admin(op,expected=200,role='fixture'):
    return transfer(ADMIN,None,{'Authorization':'Bearer '+keys[role],'X-SAM-Fixture-Op':op},expected,op)
def writer(cmd,role='actions',expected=200):
    body=json.dumps(cmd,separators=(',',':')).encode();stamp=str(int(time.time()*1000));nonce=secrets.token_hex(16)
    raw=f'sam-apex-writer-v1\nPOST\n{PATH}\n{role}\n{stamp}\n{nonce}\n{hashlib.sha256(body).hexdigest()}'.encode()
    r=transfer(PATH,body,{'Content-Type':'application/json','X-SAM-Actor':role,'X-SAM-Stamp':stamp,'X-SAM-Nonce':nonce,'X-SAM-Signature':mac(role,raw)},expected,cmd['op'])
    return r.get('result',r)
def envelope(b,role='approval'):
    raw=json.dumps(b,separators=(',',':'));digest=hashlib.sha256(raw.encode()).hexdigest()
    return {'body':raw,'approval':mac(role,f'sam-apex-operator-handoff-v1\napproval\n{digest}'.encode()),
            'verification':mac('verification',f'sam-apex-operator-handoff-v1\nverification\n{digest}'.encode())}
def handoff(payload,expected=200,role='fixture'):
    return transfer(HANDOFF,json.dumps(payload,separators=(',',':')).encode(),
        {'Content-Type':'application/json','Authorization':'Bearer '+keys[role]},expected,'handoff')
def current_body():return admin('evidence')['body']
def mark(s):print('PASS',s,flush=True)
def main():
    old=admin('status')
    assert old['state']['epoch']==0 and old['fake'] is None,'fresh synthetic object required'
    state=admin('bootstrap')['state'];assert state['owner']=='actions'
    assert admin('old-attempt')['admitted'] is True
    admin('status',401,'actions')
    b=current_body();handoff(envelope(b),409)
    mark('independent fixture authentication and non-drained writer denial')
    control=state['observed']
    reserve={'op':'reserve','epoch':state['epoch'],'kind':'ordinary-normal','issue':None,'mode':None,
        'control':control,'previousOrdinaryCheckpoint':state['ordinaryCheckpoint']['digest'],
        'plan':{'source':H('b'),'targets':{'recovery':H('1'),'desec':H('2')},
            'ordinaryCheckpoint':{'digest':H('c'),'records':['192.0.2.20','2001:db8::20']},
            'journal':{'before':{'192.0.2.10':['fixture-id',{'content':'192.0.2.10'}]},
                'initial':{'A':{'records':['192.0.2.10'],'ttl':900},'AAAA':None},
                'targets':{'recovery':{'fixture':'recovery'},'desec':{'fixture':'desec'}},
                'detail':{'test':'signed-admission'}}}}
    epoch=writer(reserve)['epoch']
    begin={'op':'begin-stage','epoch':epoch,'stage':'desec','source':H('b')}
    writer(begin,'northflank',409);writer(begin,'actions',409)
    admin('accept-late');admin('revoke');admin('old-attempt',409)
    b=current_body();assert b['fences']['desec']['oldGrantDenied'] and b['settlement']['desec']['pending']==1
    assert b['settlement']['desec']['baseline']==b['settlement']['desec']['readback']
    handoff(envelope(b),409)
    forged=deepcopy(b);forged['settlement']['desec'].update(pending=0,terminal=True)
    handoff(envelope(forged),409);admin('propose',409)
    mark('provider fence blocks new old-grant writes; pending accepted mutation prevents takeover')
    s=admin('status');assert s['fake']['sinks']['desec']['pending']==1
    admin('restart',503);fresh=admin('status')
    assert fresh['instance']!=s['instance'] and fresh['state']==s['state'] and fresh['fake']==s['fake']
    handoff(envelope(current_body()),409)
    mark('forced DO restart retains outstanding sink and held reservation')
    settled=admin('settle');assert settled['fake']['sinks']['desec']['value']==H('8')
    b=current_body();e=envelope(b)
    handoff(envelope(b,'actions'),409)
    handoff({**e,'verification':H('0')},409)
    handoff({**e,'body':e['body']+' '},409)
    stale=deepcopy(b);stale['stamp']-=31000
    for sink in stale['fences'].values():sink['evidence']['at']=stale['stamp']
    for sink in stale['settlement'].values():sink['evidence']['at']=stale['stamp']
    stale['drain']['evidence']['at']=stale['stamp']
    handoff(envelope(stale),409)
    frozen=handoff(e)['state'];assert frozen['owner'] is None and frozen['active'] is None
    handoff(e,409);mark('two independent signatures, exact evidence, expiration, recovery and replay rejection')
    b=current_body();handoff(envelope(b),409)
    admin('propose')
    b=current_body()
    wrong=deepcopy(b);wrong['fences']['recovery']['oldGrant']=H('f');handoff(envelope(wrong),409)
    s=admin('status');admin('restart',503);fresh=admin('status')
    assert fresh['instance']!=s['instance'] and fresh['state']==s['state'] and fresh['ledger']==s['ledger'] and fresh['fake']==s['fake']
    connected=handoff(envelope(current_body()))['state'];assert connected['owner']=='northflank'
    admin('old-attempt',409);assert admin('current-attempt')['admitted']
    writer({'op':'observe','control':control},'actions',409)
    writer({'op':'observe','control':control},'northflank')
    mark('frozen ledger persists and new grant enrollment exclusive to Northflank')
    admin('revoke');admin('current-attempt',409)
    out=handoff(envelope(current_body()))['state']
    assert out['owner'] is None and out['active'] is None
    final=admin('status')
    assert final['state']['owner'] is None and final['fake']['revoked'] and all(x['pending']==0 for x in final['fake']['sinks'].values())
    mark('northflank drained and final fixture frozen')
    print('SUCCESSFUL_RPC_MS',len(samples),round(min(samples),3),round(median(samples),3),round(max(samples),3),flush=True)
    print('OPERATOR_FIXTURE_OK',6,'FINAL_FROZEN',True,flush=True)
if __name__=='__main__':
    try:main()
    except Exception as e:
        import traceback
        print('OPERATOR_FIXTURE_FAILED',type(e).__name__,'line',traceback.extract_tb(e.__traceback__)[-1].lineno,str(e) if isinstance(e,AssertionError) else '',flush=True)
        raise SystemExit(1)
