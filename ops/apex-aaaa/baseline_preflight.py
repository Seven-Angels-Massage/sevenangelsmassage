"""Offline preflight only. Never reads a provider, signs, enrolls or persists."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess

from warm_checkpoint import validated
from warm_provider_adapters import digest, require

MODULE = Path(__file__).resolve().parent / 'apex-coordinator'
CHECK = """
import {prepareBaseline} from './initial_baseline.mjs';
import {readFileSync} from 'node:fs';
const x=JSON.parse(readFileSync(0,'utf8'));
const {manifest,sets}=await prepareBaseline(x);
process.stdout.write(JSON.stringify({manifest,sets}));
"""


def prepare(snapshot):
    """Return only the private manifest fields for independent review.

    Use fresh evidence collected during a supervised drain. Matching values
    alone do not prove freshness, capture completeness, or grant revocation.
    """
    x = deepcopy(snapshot)
    require(validated(x['payload']) == x['payload'], 'Unmigrated checkpoint')
    body = json.dumps(x, allow_nan=False).encode()
    require(len(body) <= 1024*1024, 'Oversize snapshot')
    try:
        result = subprocess.run(['node', '--input-type=module', '-e', CHECK],
                                cwd=MODULE, input=body, timeout=10, check=True,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        output = json.loads(result.stdout)
    except (ValueError, OSError, subprocess.SubprocessError):
        raise ValueError('Baseline held for review') from None
    m = output['manifest']
    require(m['control'] == x['control'] and m['baselines']['recovery'] == digest(x['saved'])
            and m['seedDigest'] == digest(dict(sets=output['sets'], payload=x['payload'])),
            'Cross-runtime snapshot mismatch')
    return m
