"""Manual switch guarantees at the actual transport boundary, no external I/O."""
from copy import deepcopy
from itertools import permutations
from threading import Barrier
from unittest import TestCase
import requests

import apex_switch
import controller as dns
import ordinary_apex
import ordinary_state
import test_warm_provider_adapters as t


class Pairs(TestCase):
    def test_both_http_writes_enter_before_either_can_return(self):
        for number in (4, 25, 32):
            f = t.AdaptersTests()
            f.setUp()
            orig_cf, orig_ds = f.wire.cf_request, f.wire.ds_request
            before = f.provider.source()
            saved = deepcopy(f.wire.store)
            initial = deepcopy(f.wire.ds)
            for mode, stamp in (("STOP", t.STOP), ("START", t.START)):
                pair = Barrier(2, timeout=3)
                calls = {}
                def transport(name, original):
                    def send(method, url, **kw):
                        if method != "GET":
                            self.assertNotIn(name, calls)
                            calls[name] = deepcopy(kw["json"])
                            if number == 32:
                                self.assertEqual(f.wire.store["phase"], "paused")
                            pair.wait()
                        return original(method, url, **kw)
                    return send
                f.provider.cf.session.request.side_effect = transport("cf", orig_cf)
                # Wire is captured by the mock at setup, so replace its callback.
                f.provider.bulk._session.request.side_effect = transport("ds", orig_ds)
                f.controls[str(number)] = {"mode":mode, "revision":stamp}
                state = dns.MaintenanceState("closed" if mode=="STOP" else "open",
                    closed_at=stamp if mode=="STOP" else None, updated_at=stamp)
                desired = {4:t.fixtures.SwitchTests.cf,25:t.fixtures.SwitchTests.bunny}.get(number)
                outcomes, done = f.runner.switch(number, state, desired=desired if mode=="START" else None)
                self.assertTrue(done, (number, mode, outcomes))
                self.assertEqual(set(calls), {"cf","ds"})
                self.assertEqual(len(calls["cf"]["posts" if mode=="START" else "deletes"]), 2)
                self.assertCountEqual([item["type"] for item in calls["ds"]], ["A","AAAA"])
            self.assertEqual(t.checkpoint(f.wire.store), t.checkpoint(saved))
            self.assertEqual({k:v[1] for k,v in f.provider.source().items()}, {k:v[1] for k,v in before.items()})
            for kind in initial:
                self.assertCountEqual(f.wire.ds[kind], initial[kind])

    def test_ordinary_batch_ignores_order_and_preserves_every_other_group(self):
        f = t.AdaptersTests()
        f.setUp()
        for i, ip in enumerate(("8.8.8.8","2001:4860:4860::8888")):
            f.wire.cf.rows[f"{50+i:032x}"] = t.fixtures.row(ip, "extra")
        before = f.provider.source()
        normal = ordinary_apex.ordinary(before)
        self.assertEqual(len(normal), 4)
        snap = f.provider.bulk.snapshot_pair()
        untouched = set(before)-set(normal)
        for order in permutations(normal):
            rows = {ip:before[ip] for ip in (*order,*untouched)}
            records = [rows[ip][1] for ip in reversed(order)]
            journal = dict(phase="paused", closed_at=t.fixtures.SwitchTests.closed.closed_at, records=records)
            stop = apex_switch.plan_switch(32,t.fixtures.SwitchTests.closed,rows,snap,journal=journal)
            self.assertEqual(set(stop.cloudflare_target),untouched)
            self.assertEqual({r["id"] for r in stop.cloudflare_batch["deletes"]},{rows[ip][0] for ip in order})
            restore = apex_switch.plan_switch(32,t.fixtures.SwitchTests.opened,
                     {ip:before[ip] for ip in untouched},snap,journal=journal)
            self.assertEqual(restore.cloudflare_target,{ip:v[1] for ip,v in before.items()})
            self.assertEqual(len(restore.cloudflare_batch["posts"]),4)
            self.assertEqual(ordinary_state.initial(records),ordinary_state.initial(list(reversed(records))))
            for k in snap:
                self.assertEqual(set(stop.desec_targets[k]),set(snap[k].records)-set(normal))
                self.assertEqual(set(restore.desec_targets[k]),set(snap[k].records)|{ip for ip in order if rows[ip][1]["type"]==k})

    def test_failed_peer_remains_unsettled_without_repeating_the_good_write(self):
        for fault in ("cloudflare","desec"):
            f = t.AdaptersTests()
            f.setUp()
            if fault=="desec":
                f.wire.fail="desec"
            else:
                wire=f.wire.cf_request
                def lost(method, url, **options):
                    response=wire(method,url,**options)
                    if method=="POST":
                        raise requests.Timeout("synthetic lost acknowledgement")
                    return response
                f.provider.cf.session.request.side_effect=lost
            f.controls["4"]={"mode":"STOP","revision":t.STOP}
            outcomes,done=f.runner.switch(4,dns.MaintenanceState("closed",closed_at=t.STOP,updated_at=t.STOP))
            self.assertFalse(done)
            self.assertEqual(outcomes[fault],"unconfirmed")
            self.assertEqual(outcomes["desec" if fault=="cloudflare" else "cloudflare"],"verified")
            self.assertCountEqual(f.wire.calls,["cloudflare","desec"])
            self.assertIsNotNone(f.coordinator.state["active"])
            self.assertEqual(f.coordinator.state["applied"]["4"]["mode"],"START")


class OrdinaryLifecycle(TestCase):
    """Each ordered subset traverses the dispatcher, JS state and HTTP adapters."""

    def test_post_start_edits_and_paused_restoration_on_both_hosts(self):
        addresses = ("8.8.8.8", "2001:4860:4860::8888", "9.9.9.9", "2620:fe::fe")
        for actor in ("actions", "northflank"):
            cases = 0
            for length in range(len(addresses)+1):
                for order in permutations(addresses, length):
                    with self.subTest(actor=actor, records=order):
                        self.lifecycle(actor, order)
                    cases += 1
            self.assertEqual(cases, 65)

    def lifecycle(self, actor, order):
        from test_warm_runtime import RuntimeTests
        from warm_provider_adapters import live_view
        case = RuntimeTests()
        case.setUp()
        f = case.fixture
        co, wire, runtime = f.coordinator, f.wire, case.runtime
        if actor == "northflank":
            co.call("operator", dict(op="freeze", epoch=co.state["epoch"], evidence="c"*64))
            co.call("operator", dict(op="activate", owner=actor, epoch=co.state["epoch"],
                                    control=f.controls, ordinaryCheckpoint=co.state["ordinaryCheckpoint"],
                                    evidence="a"*64))
        runtime.actor = actor
        runtime.rpc = runtime.reserved.rpc = lambda cmd: co.call(actor, cmd)
        before = f.provider.source()
        original = ordinary_apex.ordinary(before)
        other = {ip:v[1] for ip,v in before.items() if ip not in original}

        def verify(expected):
            self.assertEqual(live_view(f.provider.source()), {**other, **expected})
            for kind in ("A", "AAAA"):
                wanted = {ip for ip,row in {**other, **expected}.items() if row["type"] == kind}
                if kind == "A":
                    wanted.add("1.1.1.1")  # Unrelated deSEC-only address.
                self.assertCountEqual(wire.ds[kind], wanted)

        def switch(index, mode):
            case.change(32, mode, f"2026-12-13T00:00:0{index}Z")
            wire.calls.clear()
            self.assertEqual(runtime.tick(scheduled=False).status, "api-verified")
            self.assertEqual(len(wire.calls), len(set(wire.calls)))
            self.assertEqual(wire.calls[0 if mode=="STOP" else -1], "recovery")

        switch(1, "STOP")
        verify({})
        switch(2, "START")
        verify({ip:v[1] for ip,v in original.items()})
        wire.cf.rows = {k:v for k,v in wire.cf.rows.items() if v["content"] not in original}
        edited = {ip:t.fixtures.row(ip, "manual") for ip in order}
        for j,row in enumerate(edited.values()):
            wire.cf.rows[f"{j+500:032x}"] = row
        wire.calls.clear()
        wire.barrier = Barrier(2, timeout=4)
        self.assertEqual(runtime.tick().status, "ordinary-verified")
        self.assertCountEqual(wire.calls, ["desec", "recovery"])
        wire.barrier = None
        verify(edited)
        self.assertEqual(wire.store, ordinary_state.initial(list(edited.values())))
        switch(3, "STOP")
        verify({})
        self.assertEqual({r["content"]:r for r in wire.store["records"]}, edited)
        switch(4, "START")
        verify(edited)
        self.assertEqual(wire.store, ordinary_state.initial(list(edited.values())))
        wire.calls.clear()
        self.assertEqual(runtime.tick().status, "ordinary-verified")
        self.assertEqual(wire.calls, [])
        case.discover.assert_not_called()
