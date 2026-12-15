"""Read-only observer for a private, broker-generated challenge.

No listener, writer credentials, automatic activation or controller plan.
The enrolled observer must independently read provider snapshots and issues.
Use a separate signer. Never expose the key to the controller or probe child.
"""
from copy import copy, deepcopy
from types import SimpleNamespace
from dataclasses import asdict
import json
import re
import time

import apex_switch
import controller as dns
import bunny_broker
import warm_admission
import warm_checkpoint
from warm_provider_adapters import digest, live_view, require

PREFIX = b'sam-apex-observation-v1\n'


def _pair(value):
    return {k: None if s is None else {**asdict(s), 'records':sorted(s.records)}
            for k,s in value.items()}


def _changes(prepared, before, initial, control, request):
    require(prepared and prepared.before == before and prepared.control == control and
            prepared.epoch == request['epoch'] and prepared.durable['generation'] == request['generation']
            and (prepared.initial == initial or prepared.initial is None and prepared.plan is None),
            'Independent plan changed')
    checkpoint = deepcopy(prepared.durable)
    checkpoint['payload'] = warm_checkpoint.validated(checkpoint['payload'])
    prior = live_view(before)
    target = prepared.plan.cloudflare_target if prepared.plan else prior
    require(all(prior[ip] == target[ip] for ip in prior.keys() & target.keys()),
            'Metadata change unsupported')
    retire = sorted(prior.keys() - target.keys())
    add = [target[ip] for ip in sorted(target.keys() - prior.keys())]
    mirror = []
    if prepared.plan:
        for kind in apex_switch.VALIDATE:
            old = set(initial[kind].records if initial[kind] else [])
            desired = set(prepared.plan.desec_targets[kind])
            require(old - desired == old.intersection(retire), 'Unrelated deSEC retirement')
            mirror.extend(desired - old)
        mirror.extend(r['content'] for r in add if r['content'] in
                      prepared.plan.desec_targets[r['type']])
    return dict(add=add, retire=retire, mirror=sorted(set(mirror)), checkpoint=checkpoint)


def observe(challenge, *, planner, probes, checkpoint, reserve, signer, settled_pair=None, now=lambda:int(time.time()*1000)):
    """Use the existing independent ManagedPlanner and cancellable Supervisor.

    The planner factory must wire the same pre-spend reservation callback into
    its durable budget. No controller values may implement either check.
    """
    q = deepcopy(challenge)
    require(set(q)=={'nonce','at','owner','epoch','generation','checkpoint','control',
                    'source','initial','scope'} and q['owner'] in ('actions','northflank')
            and q['scope'] in ('4','25','bunny','routine')
            and re.fullmatch('[a-f0-9]{64}',q['nonce']), 'Invalid observation challenge')
    scope = q['scope']
    planner = planner(reserve)
    if scope in ('bunny','routine'):
        # Private readback from the completed transaction, never a live
        # provider callback or controller data. Bound to q.initial below.
        require(isinstance(settled_pair,dict) and set(settled_pair)=={'A','AAAA'},
                'Missing settled mirror')
        require(digest(settled_pair)==q['initial'], 'Wrong mirror binding')
        cached = {}
        for k, validate in apex_switch.VALIDATE.items():
            raw = settled_pair[k]
            if raw is None and k == 'AAAA':
                cached[k] = None
                continue
            require(isinstance(raw,dict) and set(raw)=={'ttl','records','touched'}
                    and raw['ttl']==apex_switch.TTL and isinstance(raw['touched'],str)
                    and raw['touched'] and isinstance(raw['records'],list) and raw['records'],
                    'Incomplete settled mirror')
            records = validate(raw['records'])
            require(sorted(records)==raw['records'], 'Unnormalized settled mirror')
            cached[k] = dns.Snapshot(records,raw['ttl'],raw['touched'])
        planner = copy(planner)
        planner.providers = SimpleNamespace(source=planner.providers.source,
            bulk=SimpleNamespace(snapshot_pair=lambda:deepcopy(cached)))
        # Simulation only. Actual provider policy still applies at execution.
        planner.minimum_ttl = lambda: cached["A"].ttl
    def fresh():
        require(0 <= now()-q['at'] <= 30000, 'Expired observation')
        vector = warm_admission.validated_vector(planner.read_states())
        cp = checkpoint()
        require(digest([[k,vector[k]] for k in ('4','25','32')])==q['control'] and cp['generation']==q['generation']
                and digest(cp['payload'])==q['checkpoint'] and cp['epoch']==q['epoch']
                and cp['owner']==q['owner'], 'Stale controls or checkpoint')
        before = planner.providers.source()
        initial = planner.providers.bulk.snapshot_pair()
        require(digest(before)==q['source'] and digest(_pair(initial))==q['initial'],
                'Observer snapshot differs')
        return vector, cp, before, initial

    control, cp, before, initial = fresh()
    payload = warm_checkpoint.validated(cp['payload'])
    needs_www = scope=='4' or scope=='routine' and control['4']['mode']=='START'
    if needs_www:
        require(planner.source_ready() is True, 'Source configuration held')
    evidence = {'sourceReady':True,'verified':{},'retirementVerified':{}}
    candidates = {}
    if scope in ('4','25'):
        require(control[scope]['mode']=='START', 'No managed START pending')
        args = {'control':control}
        if scope == '25':
            args['reserve_probe']=reserve
            saved = payload['bunny']
        else:
            saved = {k:payload[k] for k in ('A','AAAA')}
        answers = probes.run('cf-start' if scope=='4' else 'bunny-start',
                             {'checkpoint':saved}, **args)
        desired = {k:list(validate(answers[k])) for k,validate in apex_switch.VALIDATE.items()}
        require(all(desired.values()), 'Both address families required')
        evidence['desired']=desired
        candidates = {ip:scope for values in desired.values() for ip in values}
    else:
        proposal = bunny_broker.propose(planner,control) if scope=='bunny' else planner(control)
        change = _changes(proposal,before,initial,control,q)
        evidence['routine']=change
        rows = live_view(before)
        rows.update({row['content']:row for row in change['add']})
        for ip in change['retire'] + change['mirror']:
            row = rows[ip]
            groups = [str(n) for n,labels in apex_switch.MANAGED.items()
                      if row.get('comment')==labels[row['type']]]
            require(len(groups)==1 and control[groups[0]]['mode']=='START'
                    and (scope!='bunny' or groups==['25']), 'Outside managed observation scope')
            if ip in change['retire']:
                evidence['retirementVerified'][ip]=True
            else:
                candidates[ip]=groups[0]
    # The existing START probes already enforce independent DNS rounds,
    # pinned TLS/HTTP redirects and, for Bunny, regional probe reservations.
    # Require the same fresh checks for newly added or remirrored rows.
    confirmed = {scope:desired} if scope in ('4','25') else {}
    for group in sorted(set(candidates.values()) - confirmed.keys()):
        options = {'control':control}
        if group=='25':
            options['reserve_probe']=reserve
            saved=payload['bunny']
        else:
            saved={k:payload[k] for k in ('A','AAAA')}
        confirmed[group]=probes.run('bunny-start' if group=='25' else 'cf-start',
                                    {'checkpoint':saved}, **options)
    for ip, group in candidates.items():
        kind = 'AAAA' if ':' in ip else 'A'
        require(ip in confirmed[group].get(kind,()), 'Candidate lacks independent probe evidence')
        if group=='25':
            health=payload['bunny']['published'].get(ip,{})
            require(not health.get('incident') and not health.get('failures',0),
                    'Bunny address is under review')
        evidence['verified'][ip] = dict(issue=group,dns=True,https=True,redirect=True,quarantined=False)
    # This flag describes a checked prerequisite, never propagation of
    # the proposed target. START cannot require publication of a removed IP.
    if scope in ('routine','bunny') and change['retire']:
        for k,snapshot in initial.items():
            expected=sorted(snapshot.records) if snapshot else []
            require(probes.run('publication',{'expected':expected,'rrtype':k},
                               control=control)['verified'] is True, 'Retirement publication held')
    evidence['publicationVerified']=True
    if needs_www:
        require(planner.source_ready() is True, 'Source changed')
    fresh()
    raw=json.dumps({'challenge':q,'result':evidence},sort_keys=True,separators=(',',':'),
                   ensure_ascii=True,allow_nan=False).encode()
    require(len(raw)<=65536 and 0<=now()-q['at']<=30000, 'Observation expired or oversized')
    return {'body':raw.decode(),'signature':signer.sign(PREFIX+raw).hex()}
