"""Read-only inventory of known legacy paths. A clean scan is NOT cutover approval.
Run with PyYAML in the audit environment, not in the controller image.
"""
import json, re, subprocess, sys
import yaml

TOKEN = re.compile(
    r'\b(?:(?:CLOUDFLARE_APEX_AAAA|DESEC_APEX_(?:AAAA|A|BULK))_TOKEN|'
    r'SAM_(?:RECOVERY|WITNESS|OBSERVER|WIF)_PKCS8|APEX_(?:PRIVATE_(?:CLOUDFLARE|DESEC|RECOVERY|ISSUE_READER)|'
    r'(?:ENROLLMENT|ROLLBACK)_(?:CLOUDFLARE|DESEC|RECOVERY)(?:_TOKEN|_PKCS8)?|'
    r'ADMISSION_(?:ACTIONS|NORTHFLANK)_KEY|OPERATOR_(?:APPROVAL|VERIFIER)_KEY|'
    r'(?:REQUEST|OBSERVER|AUDIT|APPROVAL|VERIFIER)_SIGNING_PKCS8))\b', re.I)

class StrictWorkflow(yaml.BaseLoader):
    # Never let a duplicate env, permissions or jobs key hide the first value.
    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep)
        if len(mapping) != len(node.value) or '<<' in mapping:
            raise ValueError("Ambiguous workflow mapping")
        return mapping


def audit(source):
    doc = yaml.load(source, Loader=StrictWorkflow)
    def flags(obj):
        # A legacy environment alias can hold a read-only observer secret.
        # Inspect values, not the names of the destination variables.
        raw=json.dumps(obj)
        values=re.sub(r'"[A-Za-z_][A-Za-z_0-9]*": ', '', raw)
        found={m.upper() for m in TOKEN.findall(values)}
        if re.search(r'secrets\s*\[|toJSON\s*\(\s*secrets\s*\)|secrets": "inherit"',raw,re.I):
            found.add('review-indirect-secrets')
        if re.search(r'\bsecrets\s*\.\s*(?:WRAP|APEX_(?:ROLLBACK|ENROLLMENT)_WRAP)\b', raw, re.I):
            found.add('review-private-wrapping-key')
        return found
    result={}
    shared=flags({k:v for k,v in doc.items() if k in ('env','defaults')})
    for name,job in doc['jobs'].items():
        found=shared|flags(job)
        permissions=job.get('permissions',doc.get('permissions'))
        if permissions is None:
            found.add('review-default-permissions')
        elif permissions=='write-all' or isinstance(permissions,dict) and permissions.get('contents')=='write':
            found.add('contents:write')
        if 'uses' in job:
            found.add('review-reusable-workflow')
        if found:
            result[name]=sorted(found)
    return result

def scan(ref):
    def git(*args):
        return subprocess.check_output(['git',*args],text=True).strip()
    sha=git('rev-parse','--verify','--end-of-options',ref+'^{commit}')
    paths=git('ls-tree','-r','--full-tree','--name-only',sha).splitlines()
    files={p:audit(git('show',sha+':'+p)) for p in paths if p.startswith('.github/workflows/') and p.endswith(('.yaml','.yml'))}
    if not files: raise ValueError('No workflows scanned')
    print(json.dumps(dict(commit=sha,workflows=files),indent=2))
    return int(any(files.values()))

if __name__=='__main__':
    sys.exit(scan(sys.argv[1]))
