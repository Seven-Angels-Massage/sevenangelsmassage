from unittest import TestCase
from audit_writer_paths import audit

class Paths(TestCase):
    def test_metadata_not_access(self):
        self.assertEqual(audit('name: DESEC_APEX_A_TOKEN\npermissions: read-all\njobs: {read: {steps: []}}'),{})
    def test_shared_and_override(self):
        r=audit('env: {key: DESEC_APEX_BULK_TOKEN}\npermissions: {contents: write}\njobs: {a: {}, b: {permissions: read-all}}')
        self.assertEqual(r,{'a':['DESEC_APEX_BULK_TOKEN','contents:write'],'b':['DESEC_APEX_BULK_TOKEN']})
    def test_indirect(self):
        self.assertIn('review-indirect-secrets',audit('jobs: {a: {uses: local, secrets: inherit}}')['a'])

    def test_alias_not_secret_source(self):
        self.assertEqual(audit('permissions: read-all\njobs: {read: {env: {DESEC_APEX_A_TOKEN: "${{ secrets.DESEC_APEX_OBSERVER_TOKEN }}"}}}'), {})

    def test_real_workflow_boundaries(self):
        from pathlib import Path
        import yaml
        root = Path(__file__).resolve().parents[2] / '.github/workflows'
        checks = (root / 'apex-aaaa-checks.yml').read_text()
        self.assertNotIn('prepare_token', checks)
        self.assertNotIn('credential', yaml.safe_load(checks)['jobs'])
        self.assertFalse(any('TOKEN' in flag for flags in audit(checks).values() for flag in flags))
        source = (root / 'apex-aaaa.yml').read_text()
        jobs = yaml.safe_load(source)['jobs']
        flags = audit(source)
        readers = {'dual-preview', 'publication-early', 'publication'}
        self.assertEqual(set(jobs), readers | {'controller', 'switch', 'bunny-watch'})
        for name in readers:
            job = str(jobs[name])
            self.assertIn('secrets.CLOUDFLARE_APEX_OBSERVER_TOKEN', job)
            self.assertIn('secrets.DESEC_APEX_OBSERVER_TOKEN', job)
            self.assertNotIn(name, flags)
        for name in jobs:
            expected = set()
            if name not in readers:
                expected.add('CLOUDFLARE_APEX_AAAA_TOKEN')
            if name in ('controller', 'switch'):
                expected.add('DESEC_APEX_BULK_TOKEN')
            actual = {x for x in flags.get(name, []) if x.endswith('_TOKEN')}
            self.assertEqual(actual, expected, name)
            self.assertNotIn('review-indirect-secrets', flags.get(name, []))

    def test_journals_and_checkpoint_do_not_get_writers(self):
        from pathlib import Path
        import yaml
        path = Path(__file__).resolve().parents[2] / '.github/workflows/apex-aaaa.yml'
        jobs = yaml.safe_load(path.read_text())['jobs']
        def step(job, command):
            return next(s for s in jobs[job]['steps'] if command in s.get('run', ''))
        for job, command in [('controller','ordinary_apex.py prepare'),
                             ('controller','ordinary_apex.py verify'),
                             ('switch','apex_switch.py prepare')]:
            env = step(job,command)['env']
            self.assertEqual(env['CLOUDFLARE_APEX_AAAA_TOKEN'], '${{ secrets.CLOUDFLARE_APEX_OBSERVER_TOKEN }}')
        self.assertIn('secrets.CLOUDFLARE_APEX_AAAA_TOKEN', str(step('controller','ordinary_apex.py apply')))
        report = next(s for s in jobs['controller']['steps'] if s.get('id') == 'ipv4')
        self.assertNotIn('secrets.', str(report))
