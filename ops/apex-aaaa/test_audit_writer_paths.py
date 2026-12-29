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

    def test_private_grants_signers_and_controller_keys(self):
        for name in ('SAM_RECOVERY_PKCS8', 'APEX_PRIVATE_RECOVERY', 'APEX_PRIVATE_DESEC', 'APEX_PRIVATE_CLOUDFLARE',
                     'APEX_PRIVATE_ISSUE_READER', 'APEX_REQUEST_SIGNING_PKCS8',
                     'APEX_ADMISSION_NORTHFLANK_KEY', 'APEX_OPERATOR_APPROVAL_KEY'):
            src = 'permissions: read-all\njobs: {job: {env: {ALIAS: "${{ secrets.' + name + ' }}"}}}'
            self.assertEqual(audit(src), {'job':[name]})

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
            self.assertEqual('secrets.CLOUDFLARE_APEX_OBSERVER_TOKEN' in job, name=='dual-preview')
            self.assertEqual('secrets.DESEC_APEX_OBSERVER_TOKEN' in job, name=='dual-preview')
            self.assertNotIn(name, flags)
        self.assertEqual(flags,{})
        for name in set(jobs)-readers:
            job=jobs[name]
            self.assertEqual(job["permissions"],{"contents":"read","issues":"read"})
            self.assertIn("refs/heads/main",job["if"])
            steps=job["steps"]
            wake=next(step for step in steps if step.get("id")=="apply")
            self.assertEqual(wake["run"],"python -u ops/apex-aaaa/actions_bridge.py")
            self.assertEqual(wake["env"]["ACTIONS_WAKE_KEY"],"${{ secrets.APEX_ACTIONS_WAKE_KEY }}")
            self.assertIn("APEX_BROKER_ACTIONS_ENABLED",wake["env"]["ENROLLED"])
            self.assertEqual(str(job).count("secrets."),1)
            self.assertFalse(any("bunny-action" in str(step) for step in steps))
        self.assertNotIn("schedule", jobs["bunny-watch"]["if"])
        self.assertIn("publication-artifact-id",jobs["switch"]["outputs"])
        self.assertIn("steps.apply.outputs.applied",jobs["switch"]["steps"][-1]["if"])

    def test_private_rollback_and_witness_inputs(self):
        for name in ('SAM_WITNESS_PKCS8', 'SAM_OBSERVER_PKCS8', 'SAM_WIF_PKCS8',
                     'APEX_ROLLBACK_CLOUDFLARE_TOKEN', 'APEX_ENROLLMENT_DESEC',
                     'APEX_ROLLBACK_RECOVERY_PKCS8'):
            job = 'permissions: read-all\njobs: {x: {env: {IN: "${{ secrets.' + name + ' }}"}}}'
            self.assertEqual(audit(job), {'x': [name]})

    def test_wrapping_material_never_belongs_in_actions(self):
        job = 'permissions: read-all\njobs: {x: {env: {ALIAS: "${{ secrets.WRAP }}"}}}'
        self.assertEqual(audit(job), {'x': ['review-private-wrapping-key']})

    def test_shadowed_permissions_do_not_pass(self):
        for fields in ('permissions: write-all, permissions: read-all',
                       'env: {A: DESEC_APEX_A_TOKEN}, env: {}', '<<: {permissions: read-all}'):
            with self.assertRaises(ValueError):
                audit('jobs: {x: {' + fields + '}}')
