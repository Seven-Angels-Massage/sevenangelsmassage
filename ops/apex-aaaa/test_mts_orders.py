"""Draft manual switch delivery. Only local synthetic providers and controls."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from itertools import permutations, product
from random import Random
from threading import Barrier
from unittest import TestCase

import actions_bridge as bridge
import controller as dns
import qualify_actions_shadow as shadow
from warm_provider_adapters import live_view


class SwitchOrders(TestCase):
    def test_concurrent_mixed_and_coalesced_reversals(self):
        c = shadow.IntegratedActions("switches")
        self.addCleanup(c.doCleanups)
        c.setUp()
        before = live_view(c.sink.source())
        saved = c.sink.recovery()[0]

        def change(n, mode, i):
            c.change(n, mode, i)
            state = c.states()[n]
            return n, state.state, state.closed_at, datetime.fromisoformat(state.updated_at)

        def send(event):
            result = c.execute("switch", event)
            bridge.validate_result(result, "switch", event)

        def together(*events):
            start = Barrier(len(events))
            def deliver(event):
                start.wait(timeout=5)
                send(event)
            with ThreadPoolExecutor(len(events)) as pool:
                list(pool.map(deliver, events))
            self.assertEqual(c.co.state()["applied"], c.sink.controls())

        old = change(32, "STOP", 0)
        latest = change(32, "START", 1)
        with self.assertRaises(dns.ControllerError):
            send(old)
        send(latest)
        self.assertEqual(c.sink.calls(), [])
        together(change(32, "STOP", 2), change(25, "STOP", 2))
        change(32, "START", 3)
        send(change(32, "STOP", 4))
        self.assertEqual(c.sink.recovery()[0]["records"], saved["records"])
        together(change(25, "START", 5), change(32, "START", 5), change(4, "STOP", 5))
        send(change(4, "START", 6))
        self.assertEqual(live_view(c.sink.source()), before)
        self.assertEqual(c.sink.recovery()[0], saved)
        self.assertEqual(len(c.rpc({"op":"report-list","after":0})["epochs"]), 8)
        c.restart()

    def test_dispatch_matrix(self):
        for actor in ("actions", "northflank"):
            with self.subTest(actor=actor):
                self._dispatch_matrix(actor)

    def _dispatch_matrix(self, actor):
        # Real dispatcher, simulated coordinator and provider completions.
        from types import SimpleNamespace
        from unittest.mock import patch
        from warm_runtime import Runtime
        from warm_admission import validated_vector
        import warm_reporting

        numbers = (4, 25, 32)
        modes = list(product(("open", "closed"), repeat=3))
        def vector(values, second):
            stamp = f"2026-12-13T00:00:0{second}Z"
            return {n: dns.MaintenanceState(v, closed_at=stamp if v=="closed" else None,
                                            updated_at=stamp) for n,v in zip(numbers, values)}
        def apply(n, state, **kw):
            self.assertEqual(state, current[n])
            self.assertNotIn(n, completed)
            if state.state == "open":
                self.assertFalse(any(v.state == "closed" and applied[str(i)] != validated_vector(current)[str(i)] for i,v in current.items()))
            applied[str(n)] = validated_vector(current)[str(n)]
            completed.append(n)
            return {}, True
        runtime = Runtime(actor=actor, rpc=lambda _: dict(owner=actor, applied=applied,
                          active=None, epoch=1), read_states=lambda: current,
                          reserved=SimpleNamespace(switch=apply), managed_history=lambda n: (),
                          discover_managed=lambda n: {"A":["a"], "AAAA":["b"]})
        with patch.object(warm_reporting, "capture", lambda *args, **kw: object()):
            cases = ((initial, order, choices)
                     for length in range(1, 4)
                     for initial, order, choices in product(modes, permutations(numbers, length),
                                                            product(("open", "closed"), repeat=length)))
            counts = [0, 0, 0]
            for initial, order, choices in cases:
                counts[len(order)-1] += 1
                completed = []
                applied = validated_vector(vector(initial, 0))
                current = vector(initial, 0)
                for n, mode in zip(order, choices):
                    current[n] = vector((mode,)*3, 1)[n]
                deferred = []
                for n in order:
                    state = current[n]
                    event = n, state.state, state.closed_at, datetime.fromisoformat(state.updated_at)
                    result = runtime.tick(scheduled=False, requested=event)
                    if result.status == "stop-pending":
                        deferred.append(event)
                    else:
                        self.assertEqual((result.status, result.issue), ("api-verified", n))
                for event in deferred:
                    result = runtime.tick(scheduled=False, requested=event)
                    self.assertEqual((result.status, result.issue), ("api-verified", event[0]))
                self.assertCountEqual(completed, order)
                self.assertEqual(applied, validated_vector(current))

            self.assertEqual(counts, [48, 192, 384])

            # Reproducible random bursts with stale, reordered deliveries.
            rng = Random(45)
            for _ in range(1000):
                completed = []
                current = vector(rng.choice(modes), 0)
                applied = validated_vector(current)
                deliveries = []
                for second in range(1, 10):
                    n = rng.choice(numbers)
                    mode = "open" if current[n].state == "closed" else "closed"
                    state = vector((mode,)*3, second)[n]
                    current[n] = state
                    deliveries.append((n, mode, state.closed_at, datetime.fromisoformat(state.updated_at)))
                rng.shuffle(deliveries)
                waiting = []
                for event in deliveries:
                    result = runtime.tick(scheduled=False, requested=event)
                    if event[3] != datetime.fromisoformat(current[event[0]].updated_at):
                        self.assertEqual(result.status, "stale-event")
                    elif result.status == "stop-pending":
                        waiting.append(event)
                    else:
                        self.assertEqual((result.status, result.issue), ("api-verified", event[0]))
                for event in waiting:
                    self.assertEqual(runtime.tick(scheduled=False, requested=event).status, "api-verified")
                self.assertEqual(applied, validated_vector(current))

    def test_signed_overlap_reaches_admission_before_first_completion(self):
        from http.server import ThreadingHTTPServer
        from tempfile import TemporaryDirectory
        from threading import Thread, Event
        from time import monotonic
        import ssl
        import requests
        import actions_receiver
        from test_actions_transport import loopback_tls

        c = shadow.IntegratedActions("switches")
        self.addCleanup(c.doCleanups)
        c.setUp()
        events = {}
        for i,n in enumerate((25, 4, 32)):
            c.change(n, "STOP", i)
            state = c.states()[n]
            events[n] = n, state.state, state.closed_at, datetime.fromisoformat(state.updated_at)

        entered, release = Event(), Event()
        admitted = {n: Event() for n in events}
        original = c.runtime.tick
        def hold(**options):
            if not entered.is_set():
                entered.set()
                self.assertTrue(release.wait(10))
            return original(**options)
        c.runtime.tick = hold

        def consume(run, nonce, stamp):
            ok = c.co.call("consume", dict(run=run, nonce=nonce, stamp=stamp))["accepted"]
            if ok:
                admitted[int(run)].set()
            return ok

        handler = actions_receiver.handler(key=c.key, revision=c.revision, consume=consume,
            authorize=lambda _: (False, None), authorize_switch=lambda n: (True, events[n]),
            execute=c.execute)
        with TemporaryDirectory() as folder, ThreadingHTTPServer(("127.0.0.1",0),handler) as server:
            context, ca = loopback_tls(folder)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()

            class Local(requests.Session):
                def send(self, request, **kwargs):
                    request.url = f"https://127.0.0.1:{server.server_port}" + bridge.PATH
                    return super().send(request, **dict(kwargs, verify=ca, timeout=45))

            def deliver(n):
                with Local() as session:
                    return bridge.submit("switch", events[n], origin="https://shadow.invalid",
                        key=c.key, revision=c.revision, run=str(n), session=session)

            try:
                with ThreadPoolExecutor(3) as pool:
                    first = pool.submit(deliver, 25)
                    try:
                        self.assertTrue(entered.wait(5))
                        start = monotonic()
                        others = [pool.submit(deliver, n) for n in (4,32)]
                        self.assertTrue(all(flag.wait(4) for flag in admitted.values()))
                        print("TLS overlap admission seconds", round(monotonic()-start, 3), flush=True)
                        self.assertFalse(first.done())
                        self.assertFalse(c.sink.calls())
                    finally:
                        release.set()
                    for n, job in zip((25,4,32), [first]+others):
                        self.assertEqual(job.result()["operation"]["issue"], n)
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(c.co.state()["applied"], c.sink.controls())
        self.assertEqual(set(c.sink.source()), {"75.2.60.5", "99.83.231.61"})
