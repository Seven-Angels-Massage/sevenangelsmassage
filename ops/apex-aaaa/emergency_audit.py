"""Read-only ledger audit. Run outside the writer's trust boundary.

All readers are pinned by the auditor, never supplied by the workflow.
They return fresh, complete GitHub responses (no redirects, caching, partial
pages or retries). Installation selection comes from the independent admin
reader, not a narrowed token. The isolated token issuer exposes sanitized
mint metadata and a reader bound to that exact grant, never the secret.
No production transport, provisioning, or signing key is installed here.
"""
from copy import deepcopy

import emergency_git as g
from emergency_desec import Held, require

ROOT = '/repos/' + g.REPO
PERMISSIONS = {'contents': 'write', 'metadata': 'read'}


def repository(row):
    require(type(row['id']) is int and row['id'] == g.LEDGER_ID and
            type(row['owner']['id']) is int and row['owner']['id'] == g.OWNER_ID and
            row['full_name'] == g.REPO and row['default_branch'] == 'main' and
            row['visibility'] == 'public' and row['archived'] is False and
            row['disabled'] is False and row['fork'] is False)


def single(page):
    require(type(page['total_count']) is int and page['total_count'] == 1 and
            type(page['repositories']) is list and len(page['repositories']) == 1)
    repository(page['repositories'][0])
    return [page['repositories'][0]['id']]


def inspect(read):
    repository(read(ROOT))
    rows = read(ROOT + '/rulesets?includes_parents=true&per_page=100')
    require(type(rows) is list and len(rows) == 2 and
            all(type(r['id']) is int for r in rows) and
            sorted(r['id'] for r in rows) == sorted([g.HISTORY_RULE, g.UPDATE_RULE]))
    rules = []
    for rid in (g.HISTORY_RULE, g.UPDATE_RULE):
        row = read(ROOT + '/rulesets/' + str(rid))
        require(row['id'] == rid)
        rules.append({k: deepcopy(row[k]) for k in (
            'id', 'source', 'source_type', 'target', 'enforcement', 'conditions',
            'bypass_actors', 'rules')})
    return rules


def locked(read):
    try:
        require(g.ledger_locked(inspect(read)))
        ref = read(ROOT + '/git/ref/heads/main')
        return (ref['ref'] == g.REF and ref['object']['type'] == 'commit'
                and ref['object']['sha'] == g.GENESIS_SHA)
    except Exception:
        return False


class Auditor:
    def __init__(self, pins, read, installation, selection, grant, sign, clock):
        g.SignedProtection(pins, None, clock)  # validate pins before any reads
        self.pins, self.read, self.clock = pins, read, clock
        self.installation, self.selection = installation, selection
        self.grant, self.sign = grant, sign

    def __call__(self, nonce, claim, status):
        try:
            start = self.clock()
            require(type(start) is int and start > 0 and g.HEX.fullmatch(nonce)
                    and g.HEX.fullmatch(claim) and status in ('claimed', *g.RESULT.values()))
            p = self.pins
            rules = inspect(self.read)
            require(g.rules_allow_ledger(rules, p.app_id))
            app = self.installation(p.installation_id)
            require(all(type(v) is int for v in (app['id'], app['app_id'], app['account']['id']))
                    and (app['id'], app['app_id'], app['account']['id']) ==
                    (p.installation_id, p.app_id, g.OWNER_ID)
                    and app['suspended_at'] is None and app['repository_selection'] == 'selected'
                    and app['permissions'] == PERMISSIONS)
            ids = single(self.selection(p.installation_id))
            metadata, token_read = self.grant(p.installation_id, nonce, claim, status)
            require(set(metadata) == {'permissions', 'installation_id', 'repository_ids'}
                    and g.encode(metadata) == g.encode(dict(permissions=PERMISSIONS,
                        installation_id=p.installation_id, repository_ids=ids)))
            token_ids = single(token_read('/installation/repositories?per_page=100'))
            report = dict(issued=start, repository=g.REPO, repository_id=p.repository_id,
                          owner_id=g.OWNER_ID, ref=g.REF, genesis=p.genesis, nonce=nonce,
                          claim=claim, status=status, app_id=p.app_id, installation_id=p.installation_id,
                          repository_selection='selected', repository_ids=ids,
                          token_repository_ids=token_ids, rulesets=rules,
                          permissions=PERMISSIONS.copy(), token_permissions=PERMISSIONS.copy())
            now = self.clock()
            require(type(now) is int and 0 <= now-start <= 15)
            signature = self.sign(g.audit_bytes(report))
            return report, signature
        except Exception:
            raise Held('Independent ledger audit unavailable') from None
