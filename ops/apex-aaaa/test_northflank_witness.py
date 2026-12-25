"""Northflank profile and fresh, bounded transport; no real network or DNS writes."""
import base64
from contextlib import redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import Mock, patch
from urllib.error import HTTPError

import ipv6_witness as witness
from test_ipv6_witness import context
from test_witness_evidence import CF1, CF2, BUNNY, sample

NOW = 1797123200


def jwt(**changes):
    claims = dict(iss=witness.NF_ISSUER, aud=witness.NF_AUDIENCE,
                  sub=witness.NF_SUBJECT, iat=NOW - 10, exp=NOW + 590)
    claims.update(changes)
    def enc(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip('=')
    return '.'.join((enc({'alg':'RS256'}), enc(claims), 'fixture-signature'))


def nf_env(path):
    return {witness.ENABLE:'true', witness.RUNTIME:witness.NF_RUNTIME,
            witness.NF_TOKEN_FILE:str(path), 'GITHUB_REPOSITORY_ID':'1123555108'}


def fake_opener(responses):
    opener = Mock()
    def reply(req, **kwargs):
        obj = Mock(status=200)
        obj.read.return_value = json.dumps(next(responses)).encode()
        obj.__enter__ = Mock(return_value=obj)
        obj.__exit__ = Mock(return_value=False)
        return obj
    opener.open.side_effect = reply
    return opener


class NorthflankWitness(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'token'
        self.env = nf_env(self.path)
        self.path.write_text(jwt())

    def test_explicit_selection_disabled_by_default_and_mixed_context_denied(self):
        self.assertEqual(witness.selected_profile(self.env), (witness.NF_PROVIDER,witness.NF_INVOKER))
        for env in ({witness.NF_TOKEN_FILE:str(self.path)},
                    {**self.env, witness.RUNTIME:'unknown'},
                    {**self.env, 'GITHUB_ACTIONS':'true'},
                    {**self.env, **context()},
                    {**self.env, witness.OIDC_ENV[0]:'https://pipelines.actions.githubusercontent.com/token'},
                    {**self.env, witness.NF_TOKEN_FILE:''}):
            self.assertIsNone(witness.selected_profile(env))
            with patch.object(witness.urllib.request,'build_opener') as build:
                with self.assertRaises(ValueError): witness.fetch(environ=env)
                build.assert_not_called()
        with patch.dict(os.environ,{**self.env, witness.ENABLE:'false'},clear=True):
            self.assertIsNone(witness.start_if_enabled())

    def test_fixed_chain_and_reread_rotated_file_each_event(self):
        opener = fake_opener(iter([{'access_token':'access'},{'token':'id'},sample()]*2))
        with patch.object(witness.urllib.request,'build_opener',return_value=opener) as build:
            self.assertEqual(witness.fetch(environ=self.env,wall_clock=lambda:NOW),sample())
            self.path.write_text(jwt(jti='rotated'))
            self.assertEqual(witness.fetch(environ=self.env,wall_clock=lambda:NOW),sample())
        self.assertEqual(build.call_count,2)
        self.assertIsInstance(build.call_args.args[0],witness.NoRedirect)
        reqs = [c.args[0] for c in opener.open.call_args_list]
        self.assertEqual(len(reqs),6)
        for offset, assertion in [(0,jwt()),(3,jwt(jti='rotated'))]:
            sts, mint, probe = reqs[offset:offset+3]
            self.assertEqual(sts.full_url,'https://sts.googleapis.com/v1/token')
            body = json.loads(sts.data)
            self.assertEqual(body['subjectToken'],assertion)
            self.assertEqual(body['audience'],'//iam.googleapis.com/'+witness.NF_PROVIDER)
            self.assertIsNone(sts.get_header('Authorization'))
            self.assertEqual(mint.full_url,'https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/'+witness.NF_INVOKER+':generateIdToken')
            self.assertEqual(json.loads(mint.data),{'audience':witness.SERVICE,'includeEmail':True})
            self.assertEqual(mint.get_header('Authorization'),'Bearer access')
            self.assertEqual(probe.full_url,witness.SERVICE+'/probe')
            self.assertEqual(probe.get_header('Authorization'),'Bearer id')
            self.assertEqual(probe.get_header('Cache-control'),'no-store')

    def test_missing_invalid_expired_or_wrong_claims_never_sent(self):
        cases = [jwt(iss='https://wrong.test'),jwt(aud='wrong'),jwt(sub='wrong'),
                 jwt(exp=NOW),jwt(iat=NOW+31,exp=NOW+500),jwt(exp=NOW+591),
                 jwt(nbf=NOW+1),jwt(iat=True),jwt(exp='bad'),
                 'not.jwt', 'x'* (witness.MAX_JWT+1), 'bad.secret.value']
        for value in cases:
            with self.subTest(case=cases.index(value)):
                self.path.write_text(value)
                with patch.object(witness.urllib.request,'build_opener') as build:
                    with self.assertRaises(ValueError): witness.fetch(environ=self.env,wall_clock=lambda:NOW)
                    build.return_value.open.assert_not_called()
        self.path.unlink()
        with patch.object(witness.urllib.request,'build_opener') as build:
            with self.assertRaises(OSError): witness.fetch(environ=self.env)
            build.return_value.open.assert_not_called()
        with patch.object(witness.urllib.request,'build_opener') as build:
            with self.assertRaises(ValueError): witness.fetch(environ=nf_env('relative'))
            build.return_value.open.assert_not_called()

    def test_auth_denial_no_retry_fallback_or_credential_log(self):
        for stage in range(3):
            opener = fake_opener(iter([{'access_token':'access'},{'token':'id'},sample()]))
            actual = opener.open.side_effect
            count = [0]
            def denied(req,**kw):
                count[0]+=1
                if count[0]==stage+1: raise HTTPError(req.full_url,403,'secret-test-error',{},None)
                return actual(req,**kw)
            opener.open.side_effect = denied
            output = io.StringIO()
            with patch.object(witness.urllib.request,'build_opener',return_value=opener), redirect_stdout(output), redirect_stderr(output):
                obj = witness.ParallelWitness(request=lambda:witness.fetch(environ=self.env,wall_clock=lambda:NOW))
                self.assertTrue(obj._ready.wait(1))
                self.assertFalse(obj.matches('cloudflare',[CF1,CF2]))
                self.assertFalse(obj.matches('bunny',[BUNNY]))
            self.assertEqual(count[0],stage+1)
            self.assertNotIn('secret-test-error',output.getvalue())

    def test_no_cross_event_replay_or_replacement_of_local_failed_probe(self):
        now = [0.0]
        first = witness.ParallelWitness(request=sample,clock=lambda:now[0])
        self.assertTrue(first._ready.wait(1))
        self.assertTrue(first.matches('cloudflare',[CF1,CF2]))
        now[0]+=witness.FRESHNESS+.001
        self.assertFalse(first.matches('cloudflare',[CF1,CF2]))
        second = witness.ParallelWitness(request=Mock(side_effect=OSError('offline')),clock=lambda:now[0])
        self.assertTrue(second._ready.wait(1))
        self.assertFalse(second.matches('cloudflare',[CF1,CF2]))
        self.assertFalse(second.matches('ordinary',[CF1,CF2]))
        fresh = witness.ParallelWitness(request=sample)
        self.assertTrue(fresh._ready.wait(1))
        self.assertEqual(fresh.validate_cloudflare([CF1,CF2],lambda _:False,no_route=lambda x:x==CF1),'AAAA_HTTPS_HOLD')
        self.assertFalse(fresh.matches('cloudflare',[CF1]))

    def test_only_eligible_managed_children_receive_northflank_profile(self):
        import managed_discovery as m
        before = {4:('open',None),25:('open',None),32:('open',None)}
        for task,payload,allowed in [('A',{},False),('AAAA',{},True),('bunny',{},False),
                                      ('switch',{'number':32},False),('switch',{'number':4},True),('switch',{'number':25},True)]:
            with patch.dict(os.environ,self.env,clear=True),patch.object(m.subprocess,'Popen') as spawn:
                spawn.return_value.wait.return_value=1
                with patch.object(m,'terminate'),self.assertRaises(m.dns.ControllerError):
                    m.run(task,payload,snapshot=lambda:before,guard=lambda:None)
                env=spawn.call_args.kwargs['env']
                self.assertEqual(all(k in env for k in (witness.ENABLE,witness.RUNTIME,witness.NF_TOKEN_FILE)),allowed)
                self.assertFalse(any(k in env for k in witness.OIDC_ENV))
                if allowed: self.assertEqual(witness.selected_profile(env),(witness.NF_PROVIDER,witness.NF_INVOKER))


class ControllerIdentity(TestCase):
    def test_federation_restricted_to_diagnostic_service_and_matching_actor(self):
        dest="https://sam-apex-rc2-0123456789ab-796339105798.us-central1.run.app"
        gh={**context(), witness.OIDC_ENV[0]:"https://pipelines.actions.githubusercontent.com/token",
            witness.OIDC_ENV[1]:"fixture"}
        nf=nf_env("/test")
        with patch.object(witness,"_federate",return_value="fixture") as call:
            for actor,env in (("actions",gh),("northflank",nf)):
                self.assertEqual(witness.diagnostic_token(actor,dest,5,environ=env),"fixture")
                self.assertRaises(ValueError,witness.diagnostic_token,actor,witness.SERVICE,5,environ=env)
                self.assertRaises(ValueError,witness.diagnostic_token,actor,dest+".example",5,environ=env)
                self.assertRaises(ValueError,witness.diagnostic_token,actor,dest,5,environ=nf if env is gh else gh)
            self.assertEqual(call.call_count,2)
