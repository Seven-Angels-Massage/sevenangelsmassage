"""Draft ledger for emergency_desec.execute. No workflow or provisioning.

An isolated repository stores one sanitized event per commit. A single
fast-forward is the claim. On ANY uncertainty abandon the run without
sending. Never pull/rebase/retry a conflict. Pin the initial commit out of
band and keep its ref protected against deletion, force or other writers.
"""
from hashlib import sha256
import json
import re
import secrets
import subprocess
from tempfile import TemporaryDirectory

from dataclasses import dataclass
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from emergency_desec import REPO as WORKFLOW_REPO, Held, encode, require

# The emergency workflow stays on reviewed website main. Its installation
# token must only reach this separate ledger, never the workflow repository.
REPO = 'Seven-Angels-Massage/sam-apex-emergency-ledger'
OWNER_ID = 235253333
WEBSITE_ID = 1123555108

LEDGER_ID = 1498017950
GENESIS_SHA = 'c99b6a3416933487df850d7895524c3fbe6a3434'
REF = 'refs/heads/main'
REMOTE = 'https://github.com/' + REPO + '.git'
FILE = 'decision.json'
GENESIS = {'version': 1, 'status': 'empty'}
RESULT = {'switch':'desec-only-verified', 'handback':'ready-for-reviewed-handback'}
HEX = re.compile('[a-f0-9]{64}')
OID = re.compile('[a-f0-9]{40}')


def tag(kind, value):
    return sha256(('sam-ledger-v1/' + kind + '/' + value).encode()).hexdigest()


class Branch:
    """Ephemeral bare repository, no checkout or credential in the URL.

    Production use requires a separately scoped noninteractive credential
    helper and an independently audited ruleset before each operation.
    """
    def __init__(self, directory):
        self.directory = directory
        self.remote = REMOTE
        self.git('init', '--bare', '--quiet', '--object-format=sha1', '.')

    def git(self, *args, body=None):
        import os
        env = {k: os.environ[k] for k in ('PATH','HOME','GIT_ASKPASS') if k in os.environ}
        env.update(GIT_TERMINAL_PROMPT='0', GIT_NO_REPLACE_OBJECTS='1',
                   GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
        try:
            return subprocess.run(['git', '-c', 'user.name=SAM ledger', '-c',
                'user.email=ledger@invalid.example', '-c', 'core.hooksPath=/dev/null',
                '-c', 'http.followRedirects=false', *args], cwd=self.directory, env=env,
                input=body, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                check=True, timeout=20).stdout.decode('ascii').strip()
        except (OSError, subprocess.SubprocessError, UnicodeError):
            raise Held('Ledger operation unconfirmed') from None

    def read(self, genesis):
        self.git('fetch','--quiet','--no-tags','--no-recurse-submodules',self.remote,REF)
        head = self.git('rev-parse','--verify','FETCH_HEAD')
        require(OID.fullmatch(head))
        chain = self.git('rev-list','--reverse','--parents',head).splitlines()
        require(0 < len(chain) <= 4096 and chain[0] == genesis)
        prior = None
        rows = []
        for line in chain:
            oid, *parents = line.split()
            require(parents == ([prior] if prior else []))
            tree = self.git('ls-tree',oid)
            require(re.fullmatch(r'100644 blob [a-f0-9]{40}\tdecision\.json', tree))
            raw = self.git('show',oid+':'+FILE)
            require(len(raw) <= 1024)
            row = json.loads(raw)
            require(encode(row).decode() == raw)
            rows.append(row)
            prior = oid
        require(prior == head and rows[0] == GENESIS)
        return head, rows[1:]

    def append(self, head, row):
        blob = self.git('hash-object','-w','--stdin',body=encode(row))
        tree = self.git('mktree',body=f'100644 blob {blob}\t{FILE}\n'.encode())
        oid = self.git('commit-tree',tree,'-p',head,'-m','Record emergency decision')
        # No '+' refspec. Competing proposals are siblings. Only one can win.
        self.git('push','--quiet','--no-follow-tags',self.remote,oid+':'+REF)
        require(self.git('ls-remote','--exit-code',self.remote,REF) == oid+'\t'+REF)
        return oid


def validate(events):
    prior = None
    incidents, runs = set(), set()
    for row in events:
        require(set(row) == {'serial','incident','run','phase','claim','nonce','status'})
        require(all(HEX.fullmatch(row[k]) for k in ('incident','run','claim','nonce')))
        require(type(row['serial']) is int and row['phase'] in RESULT)
        if prior and prior['status']=='claimed':
            require(row == {**prior,'status':RESULT[prior['phase']]})
        else:
            require(row['status']=='claimed' and row['run'] not in runs and
                    row['serial'] == (prior['serial']+1 if prior else 1))
            if prior is None or prior['phase']=='handback':
                require(row['phase']=='switch' and row['incident'] not in incidents)
                incidents.add(row['incident'])
            else:
                require(row['incident']==prior['incident'])
            runs.add(row['run'])
        prior = row
    return prior


class GitLedger:
    def __init__(self, genesis, protected, *, branch=Branch):
        require(OID.fullmatch(genesis) and genesis != '0'*40)
        if branch is Branch:
            require(type(protected) is SignedProtection and genesis==GENESIS_SHA
                    and protected.pins.genesis==GENESIS_SHA)
        self.genesis, self.protected, self.branch = genesis, protected, branch
        self.pending = None

    def _append(self, row, parent=None):
        require(REPO != WORKFLOW_REPO and isinstance(row.get('claim'),str)
                and HEX.fullmatch(row['claim']) and row['status'] in ('claimed', *RESULT.values()))
        require(self.protected(REPO, REF, self.genesis, row['claim'], row['status']) is True)
        with TemporaryDirectory() as path:
            repo = self.branch(path)
            head, events = repo.read(self.genesis)
            require(parent is None or head == parent)
            validate(events+[row])
            require(self.protected(REPO, REF, self.genesis, row['claim'], row['status']) is True)
            require(len(events)<4095 and (row['status']!='claimed' or len(events)<4094))
            return repo.append(head,row)

    def claim(self, incident, serial, run, phase, claim):
        require(self.pending is None)
        row = dict(serial=serial,incident=tag('incident',incident),run=tag('run',run),
                   phase=phase,claim=claim,nonce=secrets.token_hex(32),status='claimed')
        self.pending = self._append(row), row
        return True

    def finish(self, claim, result):
        require(self.pending is not None)
        parent, row = self.pending
        require(row['claim']==claim and RESULT[row['phase']]==result)
        self._append({**row,'status':result},parent)
        self.pending = None
        return True


def rules_allow_ledger(rulesets, app_id):
    """Conservative check of complete, unredacted GitHub ruleset details.

    Require two independent active rulesets with exact branch targeting.
    The sole update actor must have no exemption from history protection.
    The caller must independently authenticate the repository and app.
    """
    if type(app_id) is not int or app_id <= 0:
        return False
    integrity = writer = False
    for r in rulesets:
        if (r.get('enforcement') != 'active' or r.get('target') != 'branch' or
                r.get('conditions') != {'ref_name': {'include':[REF],'exclude':[]}}):
            continue
        rules = {rule['type'] for rule in r['rules']}
        bypass = r.get('bypass_actors')
        if bypass == [] and {'deletion','non_fast_forward','required_linear_history'} <= rules:
            integrity = True
        if ('update' in rules and isinstance(bypass,list) and len(bypass)==1
                and bypass[0].get('actor_type')=='Integration'
                and type(bypass[0].get('actor_id')) is int and bypass[0]['actor_id']==app_id
                and bypass[0].get('bypass_mode')=='always'):
            writer = True
    return integrity and writer


@dataclass(frozen=True)
class LedgerPins:
    repository_id: int
    app_id: int
    installation_id: int
    integrity_rule: int
    writer_rule: int
    genesis: str
    audit_key: bytes


def audit_bytes(report):
    return b'sam-apex-ledger-audit-v1\n' + encode(report)


class SignedProtection:
    """Verify a fresh independent audit before reading and again before pushing.

    Pins and audit transport are supplied out of band. No key, installation,
    token minting or workflow is provisioned by this module.
    """
    def __init__(self, pins, audit, clock):
        require(isinstance(pins, LedgerPins))
        require(all(type(n) is int and n>0 for n in (
            pins.repository_id, pins.app_id, pins.installation_id,
            pins.integrity_rule, pins.writer_rule)))
        require(pins.repository_id == LEDGER_ID != WEBSITE_ID and pins.integrity_rule != pins.writer_rule)
        require(pins.genesis == GENESIS_SHA)
        self.pins, self.audit, self.clock = pins, audit, clock
        self.key = Ed25519PublicKey.from_public_bytes(pins.audit_key)

    def __call__(self, repository, ref, genesis, claim, status):
        p = self.pins
        require((repository,ref,genesis)==(REPO,REF,p.genesis))
        nonce = secrets.token_hex(32)
        expected = dict(repository=REPO, repository_id=p.repository_id, owner_id=OWNER_ID,
                        ref=REF, genesis=genesis, claim=claim, status=status, nonce=nonce,
                        app_id=p.app_id, installation_id=p.installation_id,
                        repository_selection='selected', repository_ids=[p.repository_id],
                        token_repository_ids=[p.repository_id],
                        permissions={'contents':'write','metadata':'read'},
                        token_permissions={'contents':'write','metadata':'read'})
        try:
            # Only the nonce and decision binding leave the verifier. The
            # auditor must independently resolve the live installation and rules.
            report, signature = self.audit(nonce, claim, status)
            body = audit_bytes(report)
            self.key.verify(signature,body)
            data = json.loads(body.split(b'\n',1)[1])
            issued, rules = data.pop('issued'), data.pop('rulesets')
            now = self.clock()
            require(type(issued) is int and type(now) is int and 0<=now-issued<=15)
            require(encode(data)==encode(expected))
            require(isinstance(rules,list) and len(rules)==2)
            require(all(type(r['id']) is int and r.get('source_type')=='Repository'
                        and r.get('source')==REPO for r in rules))
            by_id = {r['id']:r for r in rules}
            integrity, writer = by_id[p.integrity_rule], by_id[p.writer_rule]
            require(integrity.get('bypass_actors')==[] and
                    rules_allow_ledger([integrity,writer],p.app_id))
            return True
        except (InvalidSignature, ValueError, TypeError, KeyError, AttributeError, OSError):
            raise Held('Ledger audit unavailable or invalid') from None
