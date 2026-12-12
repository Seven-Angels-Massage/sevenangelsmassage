import errno
import json
import os
import threading
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

import ipv6_witness as w
from test_witness_evidence import CF1, CF2, BUNNY, sample


def context(ref=w.DIAG_REF, event="push", workflow="apex-ipv6-wif-diagnostic.yml"):
    return dict(zip(w.CONTEXT_ENV, ("1123555108", "235253333", ref,
                                  w.REPOSITORY + "/.github/workflows/" + workflow + "@" + ref,
                                  event, "github-hosted")))


class WitnessTransport(TestCase):
    def test_identity_profiles_allow_only_exact_claim_context(self):
        diag = context()
        self.assertEqual(w.identity_profile(diag), (w.PROVIDER, w.INVOKER))
        for event in w.PROD_EVENTS:
            prod = context(w.PROD_REF, event, "apex-aaaa.yml")
            self.assertEqual(w.identity_profile(prod), (w.PROD_PROVIDER, w.PROD_INVOKER))
            for key in w.CONTEXT_ENV:
                with self.subTest(key=key, event=event):
                    self.assertIsNone(w.identity_profile({**prod, key: "wrong"}))
                    without = dict(prod); without.pop(key)
                    self.assertIsNone(w.identity_profile(without))
        for event in ("push", "pull_request", "pull_request_target"):
            self.assertIsNone(w.identity_profile(context(w.PROD_REF, event, "apex-aaaa.yml")))
        self.assertIsNone(w.identity_profile(context(w.DIAG_REF, "issues")))
        self.assertIsNone(w.identity_profile(context(w.DIAG_REF, "push", "apex-aaaa.yml")))

    def test_unapproved_context_never_requests_a_token(self):
        with patch.object(w.urllib.request, "build_opener") as build:
            with self.assertRaises(ValueError):
                w.fetch(environ={**context(w.PROD_REF, "push", "apex-aaaa.yml"),
                                 w.OIDC_ENV[0]: "https://pipelines.actions.githubusercontent.com/request",
                                 w.OIDC_ENV[1]: "test"})
            build.assert_not_called()

    def test_production_chain_uses_separate_fixed_audience_and_invoker(self):
        responses = iter([{"value":"oidc"}, {"access_token":"access"}, {"token":"id"}, sample()])
        opener = Mock()
        def reply(req, **kwargs):
            obj = Mock(status=200)
            obj.read.return_value = json.dumps(next(responses)).encode()
            obj.__enter__ = Mock(return_value=obj)
            obj.__exit__ = Mock(return_value=False)
            return obj
        opener.open.side_effect = reply
        env = {**context(w.PROD_REF, "issues", "apex-aaaa.yml"),
               w.OIDC_ENV[0]: "https://pipelines.actions.githubusercontent.com/request",
               w.OIDC_ENV[1]: "runner"}
        with patch.object(w.urllib.request, "build_opener", return_value=opener):
            self.assertEqual(w.fetch(environ=env), sample())
        reqs = [call.args[0] for call in opener.open.call_args_list]
        self.assertEqual(json.loads(reqs[1].data)["audience"], "//iam.googleapis.com/" + w.PROD_PROVIDER)
        self.assertIn(w.PROD_INVOKER + ":generateIdToken", reqs[2].full_url)
        self.assertNotIn(w.INVOKER, reqs[2].full_url)
        self.assertEqual(reqs[3].full_url, w.SERVICE + "/probe")

    def test_fixed_keyless_chain_no_token_log_or_redirect(self):
        responses = [{"value": "oidc"}, {"access_token": "access"},
                     {"token": "identity"}, sample()]
        opener = Mock()
        def reply(req, **kwargs):
            payload = json.dumps(responses.pop(0)).encode()
            obj = Mock(status=200)
            obj.read.return_value = payload
            obj.__enter__ = Mock(return_value=obj)
            obj.__exit__ = Mock(return_value=False)
            return obj
        opener.open.side_effect = reply
        env = {**context(), w.OIDC_ENV[0]: "https://pipelines.actions.githubusercontent.com/request?foo=bar",
               w.OIDC_ENV[1]: "runner"}
        with patch.object(w.urllib.request, "build_opener", return_value=opener) as build:
            self.assertEqual(w.fetch(environ=env), sample())
        self.assertIsInstance(build.call_args.args[0], w.NoRedirect)
        requests = [call.args[0] for call in opener.open.call_args_list]
        self.assertEqual(len(requests), 4)
        self.assertIn("audience=https%3A%2F%2Fiam.googleapis.com%2F", requests[0].full_url)
        self.assertEqual(requests[0].get_header("Authorization"), "Bearer runner")
        self.assertEqual(requests[1].full_url, "https://sts.googleapis.com/v1/token")
        self.assertEqual(json.loads(requests[1].data)["subjectToken"], "oidc")
        self.assertEqual(requests[2].get_header("Authorization"), "Bearer access")
        self.assertEqual(json.loads(requests[2].data)["audience"], w.SERVICE)
        self.assertEqual(requests[3].full_url, w.SERVICE + "/probe")
        self.assertEqual(requests[3].get_header("Authorization"), "Bearer identity")
        self.assertEqual(requests[3].method, "GET")
        self.assertIsNone(w.NoRedirect().redirect_request(None, None, 302, "", {}, "https://other.test"))

    def test_oidc_endpoint_validation(self):
        for url in ("http://pipelines.actions.githubusercontent.com/a",
                    "https://pipelines.actions.githubusercontent.com.evil.test/",
                    "https://evil.test/", "https://user@pipelines.actions.githubusercontent.com/a",
                    "https://pipelines.actions.githubusercontent.com:444/a"):
            with self.subTest(url=url), patch.object(w.urllib.request, "build_opener") as opener:
                with self.assertRaises(ValueError):
                    w.fetch(environ={**context(), w.OIDC_ENV[0]: url, w.OIDC_ENV[1]: "runner"})
                opener.return_value.open.assert_not_called()

    def test_only_definite_missing_kernel_route(self):
        for code, result in [(errno.ENETUNREACH, True), (errno.EAFNOSUPPORT, True),
                             (errno.EADDRNOTAVAIL, True), (errno.ENODEV, True),
                             (errno.ECONNREFUSED, False), (errno.ETIMEDOUT, False),
                             (errno.EACCES, False)]:
            with self.subTest(code=code), patch.object(w.socket, "socket") as sock:
                sock.return_value.__enter__.return_value.connect.side_effect = OSError(code, "test")
                self.assertEqual(w.no_local_ipv6_route(CF1), result)
                sock.return_value.__enter__.return_value.send.assert_not_called()
        with patch.object(w.socket, "socket"):
            self.assertFalse(w.no_local_ipv6_route(CF1))

    def test_disabled_by_default_and_missing_runner_credentials(self):
        for env in ({}, {w.ENABLE:"false"}, {w.ENABLE:"true", w.OIDC_ENV[0]:"https://x"}):
            with patch.dict(os.environ, env, clear=True), patch.object(w, "ParallelWitness") as start:
                self.assertIsNone(w.start_if_enabled())
                start.assert_not_called()
        with patch.dict(os.environ, {**context(), w.ENABLE:"true", w.OIDC_ENV[0]:"https://x",
                                    w.OIDC_ENV[1]:"test"}, clear=True), patch.object(w, "ParallelWitness") as start:
            self.assertIs(w.start_if_enabled(), start.return_value)


class WitnessAdmission(TestCase):
    def ready(self, data=None):
        witness = w.ParallelWitness(request=lambda: sample() if data is None else data)
        self.assertTrue(witness._ready.wait(1))
        return witness

    def test_exact_set_native_fallback_only_without_route(self):
        witness = self.ready()
        direct = Mock(return_value=True)
        self.assertIsNone(witness.validate_cloudflare([CF1, CF2], direct, no_route=lambda _: True))
        direct.assert_not_called()
        self.assertEqual(witness.validate_cloudflare([CF1], direct, no_route=lambda _: True),
                         "AAAA_HTTPS_HOLD")

    def test_real_failure_never_overridden_even_if_other_ip_no_route(self):
        witness = self.ready()
        direct = Mock(return_value=False)
        self.assertEqual(witness.validate_cloudflare([CF1, CF2], direct, no_route=lambda ip: ip == CF2),
                         "AAAA_HTTPS_HOLD")
        direct.assert_called_once_with(CF1)

    def test_direct_success_does_not_wait_or_need_witness(self):
        release = threading.Event()
        witness = w.ParallelWitness(request=lambda: (release.wait(2), sample())[1])
        try:
            self.assertFalse(witness._ready.is_set())
            with patch.object(witness, "matches", side_effect=AssertionError("unexpected wait")):
                self.assertIsNone(witness.validate_cloudflare([CF1, CF2], lambda _: True,
                                                               no_route=lambda _: False))
            self.assertFalse(witness._ready.is_set())
        finally:
            release.set()
            self.assertTrue(witness._ready.wait(1))

    def test_invalid_native_curl_or_failed_auth_fails_closed(self):
        data = sample()
        data["results"][0]["tls"] = False
        self.assertEqual(self.ready(data).validate_cloudflare([CF1, CF2], Mock(),
                          no_route=lambda _: True), "AAAA_HTTPS_HOLD")
        witness = w.ParallelWitness(request=Mock(side_effect=OSError("auth failed")))
        self.assertTrue(witness._ready.wait(1))
        self.assertFalse(witness.matches("cloudflare", [CF1, CF2], wait=True))

    def test_stale_or_late_response_never_used(self):
        current = [1.0]
        witness = w.ParallelWitness(request=sample, clock=lambda: current[0])
        self.assertTrue(witness._ready.wait(1))
        self.assertTrue(witness.matches("cloudflare", [CF1, CF2]))
        current[0] += w.FRESHNESS + 0.01
        self.assertFalse(witness.matches("cloudflare", [CF1, CF2], wait=True))
        current[0] += w.BUDGET
        self.assertFalse(witness.matches("cloudflare", [CF1, CF2], wait=True))

    def test_bunny_exact_match_only_advisory_and_no_wait(self):
        witness = self.ready()
        self.assertTrue(witness.matches("bunny", [BUNNY]))
        self.assertFalse(witness.matches("bunny", [CF1]))
        self.assertFalse(witness.matches("ordinary", [CF1]))


class ControllerIntegration(TestCase):
    def test_actual_cloudflare_start_both_cached_and_changed_sources(self):
        import apex_switch as switch
        import chat_notify as chat
        import controller as dns
        import dual_controller as cf
        import reconcile_state as v6
        endpoints = {host: tuple(sorted(dns.BOOTSTRAP[host])) for host in dns.CF_NS}
        addresses = tuple(sorted((CF1, CF2)))
        for previous, expected_rounds in [(list(addresses), 1), ([], 4)]:
            state = v6.empty()
            state.update(control="closed", source=previous)
            obs = cf.Sample((dns.Probe("healthy", addresses),)*2, ("healthy",)*2)
            witness = w.ParallelWitness(request=sample)
            self.assertTrue(witness._ready.wait(1))
            with (patch.object(switch, "gh_credentials", return_value=("mock", "123")),
                  patch.object(v6, "Store") as store,
                  patch.object(dns, "discover", return_value=(endpoints, True)),
                  patch.object(cf, "sample", return_value=obs) as observe,
                  patch.object(cf.time, "sleep"),
                  patch.object(cf, "https_ok", return_value=False) as curl,
                  patch.object(witness, "validate_cloudflare", wraps=lambda values, direct:
                               w.ParallelWitness.validate_cloudflare(witness, values, direct,
                                   no_route=lambda _: True))):
                store.return_value.restore.return_value = state, None
                self.assertEqual(switch.cloudflare_source("AAAA", True, witness=witness),
                                 ("sync", addresses, "DUAL_SYNC"))
                self.assertEqual(observe.call_count, expected_rounds)
                curl.assert_not_called()

    def test_bunny_does_not_replace_manila_source_or_https_failure(self):
        import apex_switch as switch
        with (patch.object(switch.ipv6_witness, "start_if_enabled") as create,
              patch.object(switch, "bunny_state", return_value={}),
              patch.object(switch.bunny_watch, "start_candidates", return_value={}) as existing):
            self.assertEqual(switch.candidates(25, token="mock"), {})
            existing.assert_called_once()
            create.return_value.matches.assert_not_called()
        with (patch.object(switch.ipv6_witness, "start_if_enabled") as create,
              patch.object(switch, "bunny_state", return_value={}),
              patch.object(switch.bunny_watch, "start_candidates", return_value={"A":["8.8.8.8"],"AAAA":[BUNNY]})):
            create.return_value.matches.return_value = False
            self.assertEqual(switch.candidates(25, token="mock"), {"A":["8.8.8.8"],"AAAA":[BUNNY]})
            create.return_value.matches.assert_called_once_with("bunny", [BUNNY])

    def test_oidc_forwarding_only_to_eligible_managed_children(self):
        import managed_discovery as m
        before = {4: ("open", None), 25: ("open", None), 32: ("open", None)}
        env = {**context(w.PROD_REF, "issues", "apex-aaaa.yml"), w.ENABLE:"true", w.OIDC_ENV[0]:"https://x", w.OIDC_ENV[1]:"test"}
        for task, payload, allowed in [("A", {}, False), ("AAAA", {}, True), ("bunny", {}, False),
                                       ("switch", {"number":32}, False), ("switch", {"number":4}, True),
                                       ("switch", {"number":25}, True)]:
            with patch.dict(os.environ, env, clear=True), patch.object(m.subprocess, "Popen") as spawn:
                spawn.return_value.wait.return_value = 1
                with patch.object(m, "terminate"), self.assertRaises(m.dns.ControllerError):
                    m.run(task, payload, snapshot=lambda: before, guard=lambda:None)
                child_env = spawn.call_args.kwargs["env"]
                self.assertEqual(all(key in child_env for key in (w.ENABLE, *w.OIDC_ENV, *w.CONTEXT_ENV)), allowed)
                if not allowed:
                    self.assertFalse(any(key in child_env for key in w.CONTEXT_ENV[1:]))

    def test_routine_changed_only_witness_with_no_route(self):
        import dual_controller as cf
        from unittest.mock import patch
        witness = w.ParallelWitness(request=sample)
        self.assertTrue(witness._ready.wait(1))
        with (patch.object(w, "enabled", return_value=True),
              patch.object(w, "no_local_ipv6_route", return_value=True),
              patch.object(w, "start_if_enabled", return_value=witness) as start,
              patch.object(cf, "https_ok", return_value=False) as curl):
            self.assertIsNone(cf.validate_aaaa_candidate([CF1, CF2]))
            start.assert_called_once()
            curl.assert_not_called()
        with (patch.object(w, "enabled", return_value=True),
              patch.object(w, "no_local_ipv6_route", return_value=False),
              patch.object(w, "start_if_enabled") as start,
              patch.object(cf, "https_ok", return_value=True) as curl):
            self.assertIsNone(cf.validate_aaaa_candidate([CF1, CF2]))
            start.assert_not_called()
            self.assertEqual(curl.call_count, 2)

    def test_routine_unchanged_never_starts_witness(self):
        import chat_notify as chat
        import controller as dns
        import dual_controller as cf
        import reconcile_state as v6
        values = tuple(sorted((CF1, CF2)))
        endpoints = {host: tuple(sorted(dns.BOOTSTRAP[host])) for host in dns.CF_NS}
        state = v6.empty()
        state.update(control="open", source=list(values))
        obs = cf.Sample((dns.Probe("healthy", values),)*2, ("healthy",)*2)
        with (patch.object(dns, "discover", return_value=(endpoints, True)),
              patch.object(cf, "sample", return_value=obs),
              patch.object(w, "enabled", return_value=True),
              patch.object(w, "start_if_enabled") as start,
              patch.object(w, "no_local_ipv6_route") as route,
              patch.object(cf, "https_ok") as curl):
            self.assertEqual(cf.observe_managed_source(state, chat.utcnow(), {}),
                             ("sync",values,"DUAL_SYNC"))
            start.assert_not_called()
            route.assert_not_called()
            curl.assert_not_called()
