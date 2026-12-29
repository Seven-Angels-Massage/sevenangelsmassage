"""Read-only signed publication history for opt-in controller and broker plans.

read() is a trusted latest-checkpoint reader returning (body,signature).
The authenticated private publisher must verify both provider readbacks and
record source provenance and complete survey results atomically. No provider
requests, scheduler, signer or writer are installed by this module.
"""
from copy import deepcopy
from dataclasses import asdict
import json
from time import time

import apex_switch
from parallel_witness import require
from rc2_planner import DirectPlanner, Overlap, SupplementalWithdrawal, WithdrawalPlanner

DOMAIN = b'sam-apex-rc2-retirement-v1\n'


def message(body):
    return DOMAIN + json.dumps(body, sort_keys=True, separators=(',', ':'),
                               allow_nan=False).encode()


class Published:
    def __init__(self, *, read, key, clock, wall=time):
        self.read, self.key, self.clock, self.wall = read, key, clock, wall

    def verified(self, grant, full, direct, rows):
        start = self.clock()
        data, sig = deepcopy(self.read(grant.issue))
        self.key.verify(sig, message(data))
        now = self.wall()
        require(type(data) is dict and type(data['at']) is int and 0 <= now-data['at'] < 60
                and type(data['ttl']) is int and data['ttl'] == apex_switch.TTL
                and data['published'] is True and not grant.emergency)
        for field, expected in [('grant', asdict(grant)), ('cloudflare', full),
                                ('desec', full), ('direct', direct)]:
            require(message(data[field]) == message(expected))
        # Pin IDs and owner labels, including replacements at the same IP.
        ids = {ip:entry[0] for ip,entry in rows.items()}
        require(len(set(ids.values())) == len(ids) and
                all(type(i) is str and i for i in ids.values()) and ids == data['ids'])
        labels = apex_switch.MANAGED[grant.issue]
        owned = {i for i,row in rows.values() if row.get('comment') == labels[row['type']]}
        origins = data['origin']
        require(set(origins) == owned and all(o in ('direct','supplement') for o in origins.values()))
        require(all(origins[ids[ip]] == 'direct' for family in direct.values() for ip in family))
        expires = start + 60 - (now - data['at'])
        require(self.clock() < expires)
        return data, expires

    def overlap(self, grant, full, direct, rows):
        data, expires = self.verified(grant, full, direct, rows)
        ids = frozenset(i for i,v in data['origin'].items() if v == 'direct')
        return Overlap(grant, full, direct, ids, apex_switch.TTL, expires)

    def withdrawal(self, grant, full, direct, rows):
        data, expires = self.verified(grant, full, direct, rows)
        require(grant.issue == 25)
        prior, current = data['surveys']
        for item in (prior,current):
            require(item['complete'] is True and type(item['seq']) is int and item['seq'] > 0
                    and type(item['at']) is int and type(item['reservation']) is str
                    and item['reservation'].strip() and item['budget_verified'] is True
                    and set(item['health']) == set(data['origin'])
                    and all(x in ('pass','fail') for x in item['health'].values()))
        require(prior['seq'] + 1 == current['seq'] and current['at'] == data['at']
                and 0 < current['at'] - prior['at'] <= 120
                and prior['reservation'] != current['reservation'])
        failed = frozenset(i for i,v in current['health'].items() if v == 'fail')
        previous = frozenset(i for i,v in prior['health'].items() if v == 'fail')
        extras = frozenset(i for i,v in data['origin'].items() if v == 'supplement')
        families = {row['type'] for i,row in rows.values() if i in failed}
        passed = frozenset(i for i,row in rows.values() if row['type'] in families
                           and current['health'].get(i) == 'pass')
        return SupplementalWithdrawal(grant,full,direct,apex_switch.TTL,expires,
                                      current['reservation'],extras,failed,True,previous,passed)


def planner(*, providers, durable, witnesses, history, background=False):
    """Use a separate background runtime. Never poll surveys in the ECS path."""
    args = dict(providers=providers, durable=durable, witnesses=witnesses)
    if background:
        return WithdrawalPlanner(**args, read_verified=history.withdrawal, bind_rows=True)
    return DirectPlanner(**args, overlap=history.overlap, bind_rows=True)
