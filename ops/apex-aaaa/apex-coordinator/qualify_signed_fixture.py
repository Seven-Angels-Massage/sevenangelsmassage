"""Real shadow-only signing qualification, no provider clients or production key.

Run only with the three temporary shadow keys entered without echo.
No credential values, headers or response bodies are printed.
"""
import getpass, hashlib, hmac, http.client, json, secrets, threading, time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from statistics import median

HOST='sam-apex-coordinator-shadow.sevenangelsmassage.workers.dev'
PATH='/v1/apex-writer'
ADMIN='/v1/signed-fixture-admin'
H=lambda x:x*64
HASH={'recovery':H('1'),'desec':H('2'),'cloudflare':H('3')}
CP={'digest':H('a'),'records':['192.0.2.10','2001:db8::10']}
NEXT={'digest':H('c'),'records':['192.0.2.20','2001:db8::20']}
keys={actor:getpass.getpass(actor+' temporary key: ') for actor in ('actions','northflank','operator')}
assert all(len(v)==64 and len(bytes.fromhex(v))==32 for v in keys.values()) and len(set(keys.values()))==3
local=threading.local();lock=threading.Lock();timings=defaultdict(list)

def sign(command,actor='actions',*,key_actor=None,stamp=None,nonce=None):
    body=json.dumps(command,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode()
    stamp=stamp or str(int(time.time()*1000));nonce=nonce or secrets.token_hex(16)
    digest=hashlib.sha256(body).hexdigest()
    canonical=f'sam-apex-writer-v1\nPOST\n{PATH}\n{actor}\n{stamp}\n{nonce}\n{digest}'.encode()
    signed=hmac.new(bytes.fromhex(keys[key_actor or actor]),canonical,hashlib.sha256).hexdigest()
    return body,{'Content-Type':'application/json','X-SAM-Actor':actor,'X-SAM-Stamp':stamp,'X-SAM-Nonce':nonce,'X-SAM-Signature':signed}

def transfer(path,body,headers,label,expect=200):
    if not hasattr(local,'connection'):local.connection=http.client.HTTPSConnection(HOST,timeout=8)
    start=time.monotonic()
    try:
        local.connection.request('POST',path,body,headers)
        reply=local.connection.getresponse();raw=reply.read(160*1024+1);status=reply.status
        assert len(raw)<=160*1024
        value=json.loads(raw)
    except Exception:
        local.connection.close();del local.connection
        raise RuntimeError('unconfirmed transport') from None
    elapsed=round((time.monotonic()-start)*1000,3)
    if expect is not None and status!=expect:raise AssertionError(f'{label} expected {expect}, observed {status}')
    if status==200:
        with lock:timings[label].append(elapsed)
    return status,(value if path==ADMIN else value.get('result',value)),elapsed

def call(command,actor='actions',expect=200,prepared=None):
    body,headers=prepared or sign(command,actor)
    return transfer(PATH,body,headers,command['op'],expect)

def admin(op,expect=200,key_actor='operator'):
    return transfer(ADMIN,None,{'Authorization':'Bearer '+keys[key_actor],'X-SAM-Fixture-Op':op},'admin-'+op,expect)[1]

def status(actor='actions'):return call({'op':'status'},actor)[1]
def ctrl():return {str(k):{'mode':'START','revision':'2000-01-01T00:00:00Z'} for k in (4,25,32)}
def change(c,issue,mode,n,actor='actions'):
    c=deepcopy(c);c[issue]={'mode':mode,'revision':f'2000-01-01T00:00:{n:02d}Z'}
    call({'op':'observe','control':c},actor);return c

def reserve_cmd(c,kind='ordinary-normal',issue=None,mode=None,actor='actions'):
    state=status(actor)
    stages=['recovery','desec'] if kind=='ordinary-normal' else (['recovery','cloudflare','desec'] if issue=='32' else ['cloudflare','desec'])
    return {'op':'reserve','epoch':state['epoch'],'kind':kind,'issue':issue,'mode':mode,'control':c,'previousOrdinaryCheckpoint':state['ordinaryCheckpoint']['digest'] if state['ordinaryCheckpoint'] else CP['digest'],
       'plan':{'source':H('b'),'targets':{s:HASH[s] for s in stages},'ordinaryCheckpoint':NEXT if kind=='ordinary-normal' or issue=='32' else None,
               'journal':{'before':{'192.0.2.10':['fixture-id',{'content':'192.0.2.10'}]},'initial':{'A':{'records':['192.0.2.10'],'ttl':900},'AAAA':None},'targets':{s:{'fixture':s} for s in stages},'detail':{'test':'signed-admission'}}}}

def stage_cmd(op,e,s):return {'op':op,'epoch':e,'stage':s,'source':H('b')}
def settle(e,s,actor='actions'):
    call(stage_cmd('begin-stage',e,s),actor)
    call(stage_cmd('guard',e,s),actor)
    assert call({'op':'receipt','epoch':e,'stage':s,'readback':HASH[s]},actor)[1]['status']=='verified'
def finish(e,actor='actions'):return call({'op':'complete','epoch':e,'source':H('b')},actor)[1]

def mark(name):print('PASS',name,flush=True)

def main():
    c=ctrl();start_state=status()
    # An interrupted fixture may have started the all-reserved race.
    # Cancel only the exact unstarted synthetic plan; never clear in-flight state.
    active=start_state['active']
    if active is not None:
        assert start_state['owner']=='actions' and active['actor']=='actions'
        assert active['kind']=='ordinary-normal' and active['control']==c
        assert active['plan']['source']==H('b') and all(v=='reserved' for v in active['stages'].values())
        call({'op':'cancel-unstarted','epoch':active['epoch']})
        start_state=status()
    # Freeze only an idle fixture.
    if start_state['owner'] is not None and start_state['active'] is None:
        assert admin('freeze')['state']['owner'] is None
        start_state=status()
    assert start_state['owner'] is None and start_state['active'] is None
    data,headers=sign({'op':'status'})
    transfer(PATH,data,{'Content-Type':'application/json'},'unsigned',401)
    call({'op':'status'},prepared=sign({'op':'status'},'northflank',key_actor='actions'),expect=401)
    transfer(PATH,data+b' ',headers,'tampered',401)
    call({'op':'status'},prepared=sign({'op':'status'},stamp=str(int(time.time()*1000)-31000)),expect=401)
    call({'op':'status'},prepared=sign({'op':'status'},stamp=str(int(time.time()*1000)+6000)),expect=401)
    call({'op':'activate','owner':'actions'},expect=401)
    call({'op':'status','actor':'operator'},expect=401)
    admin('status',401,'actions')
    transfer('/v1/unexpected',data,headers,'other-path',404)
    call({'op':'status'},prepared=(data,headers));call({'op':'status'},prepared=(data,headers),expect=409)
    mark('signature/authentication/tamper/expiry/replay/operator-denial')

    # Signed denied transition consumes its nonce. Use the exact next epoch so
    # this request otherwise could be admitted after fixture activation.
    denied=reserve_cmd(c);denied['epoch']=start_state['epoch']+1
    raw_denied=sign(denied);call(denied,prepared=raw_denied,expect=409)
    activated=admin('activate-actions')['state'];assert activated['owner']=='actions'
    call(denied,prepared=raw_denied,expect=409)
    nonfixture=reserve_cmd(c);nonfixture['plan']['journal']['detail']={'address':'8.8.8.8'}
    call(nonfixture,expect=409)
    invalid=deepcopy(c);invalid['4']['revision']='2026-12-13T00:00:00Z'
    call({'op':'observe','control':invalid},expect=409)
    mark('frozen/denied-nonce-persistence/synthetic-only-scope')

    # Real concurrent HTTPS requests, one epoch, distinct signed requests.
    reserve=reserve_cmd(c)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(lambda _:call(reserve,expect=None),range(2)))
    assert sorted(x[0] for x in results)==[200,409]
    e=next(x[1]['epoch'] for x in results if x[0]==200)
    call(stage_cmd('begin-stage',e,'desec'),'northflank',expect=409)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(lambda s:call(stage_cmd('begin-stage',e,s)),('desec','recovery')))
    assert all(x[1]['admitted'] for x in results)
    mark('concurrent-exclusive-owner-and-independent-normal-stages')

    # Proof of durable reply-independent replay rejection: replay a status
    # request (idempotent state) after restart while it is still fresh.
    old_status=sign({'op':'status'});call({'op':'status'},prepared=old_status)
    old=admin('status');assert old['state']['active']['stages']=={'recovery':'in-flight','desec':'in-flight'}
    admin('restart',503)
    fresh=admin('status');assert fresh['instance']!=old['instance'] and fresh['state']==old['state']
    assert 0<=int(time.time()*1000)-int(old_status[1]['X-SAM-Stamp'])<30000
    call({'op':'status'},prepared=old_status,expect=409)
    for s in ('recovery','desec'):
        call(stage_cmd('guard',e,s));assert call({'op':'receipt','epoch':e,'stage':s,'readback':HASH[s]})[1]['status']=='verified'
    finish(e)
    mark('forced-runtime-restart-persistent-reservation-and-live-nonce-replay')

    n=0;switches=[]
    for issue in ('32','4','25'):
        for mode in ('STOP','START'):
            begin=time.monotonic();n+=1;c=change(c,issue,mode,n)
            e=call(reserve_cmd(c,'switch',issue,mode))[1]['epoch']
            if issue=='32' and mode=='STOP':
                call(stage_cmd('begin-stage',e,'desec'),expect=409);stages=('recovery','cloudflare','desec')
            elif issue=='32':
                call(stage_cmd('begin-stage',e,'recovery'),expect=409);stages=('cloudflare','desec','recovery')
            else:stages=('cloudflare','desec')
            for s in stages:settle(e,s)
            finish(e)
            switches.append((issue,mode,round((time.monotonic()-begin)*1000,3)))
    assert status()['applied']==c
    for issue,mode,elapsed in switches:print('SWITCH_MS',issue,mode,elapsed,flush=True)
    mark('all-six-synthetic-switches-and-ordinary-recovery-order')

    pending=deepcopy(c);pending['4']={'mode':'STOP','revision':'2000-01-01T00:00:10Z'};pending['25']={'mode':'START','revision':'2000-01-01T00:00:11Z'}
    call({'op':'observe','control':pending})
    call(reserve_cmd(pending,'switch','25','START'),expect=409)
    e=call(reserve_cmd(pending,'switch','4','STOP'))[1]['epoch']
    for s in ('cloudflare','desec'):settle(e,s)
    finish(e)
    e=call(reserve_cmd(pending,'switch','25','START'))[1]['epoch']
    for s in ('cloudflare','desec'):settle(e,s)
    finish(e)
    c=change(pending,'4','START',12)
    e=call(reserve_cmd(c,'switch','4','START'))[1]['epoch']
    for s in ('cloudflare','desec'):settle(e,s)
    finish(e);mark('pending-stop-priority')

    e=call(reserve_cmd(c))[1]['epoch'];call(stage_cmd('begin-stage',e,'desec'))
    assert call({'op':'receipt','epoch':e,'stage':'desec','readback':None})[1]['status']=='uncertain'
    admin('freeze',409);call(reserve_cmd(c,actor='northflank'),'northflank',expect=409)
    assert admin('recover')['state']['owner'] is None
    assert admin('activate-northflank')['state']['owner']=='northflank'
    next_plan=reserve_cmd(c,actor='northflank');call(next_plan,'actions',expect=409)
    e=call(next_plan,'northflank')[1]['epoch'];settle(e,'recovery','northflank');settle(e,'desec','northflank');finish(e,'northflank')
    assert admin('freeze')['state']['owner'] is None
    mark('uncertain-hold-explicit-synthetic-recovery-and-standby-handoff')
    for op,t in sorted(timings.items()):print('RPC_MS',op,len(t),round(min(t),3),round(median(t),3),round(max(t),3),flush=True)
    print('FINAL_FROZEN',status()['owner'] is None and status()['active'] is None,flush=True)
    print('SIGNED_QUALIFICATION_OK',7,flush=True)

if __name__=='__main__':
    try:main()
    except Exception as e:
        # Print only source line and safe assertion message, not payloads.
        import traceback
        line=traceback.extract_tb(e.__traceback__)[-1].lineno
        print('SIGNED_QUALIFICATION_FAILED',type(e).__name__,'line',line,str(e) if isinstance(e,AssertionError) else '',flush=True)
        raise SystemExit(1)
