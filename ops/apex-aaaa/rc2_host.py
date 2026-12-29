"""Opt-in, controller-side RC2 composition. No authority or network defaults."""
from dataclasses import replace
from threading import Lock
from time import monotonic

from parallel_witness import Grant, require, native
from rc2_exchange import PairedVM, private_run, run_wire
from rc2_readers import compose


class Host:
    """One fresh paired transport per qualification, including subsequent ticks.

    The host binds credentials at construction. The broker independently
    authenticates the host, owns the reservation and verifies the evidence.
    submit must return True only after that verification under the live grant.
    """

    def __init__(self, *, actor, current, reserve, source_ready, sign, vm_deployment,
                 vm_key, vm_send, post, run_key, regional, submit, timeout=10):
        require(actor in ("actions", "northflank") and 0 < timeout <= 30)
        require(all(callable(f) for f in
                    (current, reserve, source_ready, sign, vm_send, post, submit)))
        self.actor, self.current, self.reserve = actor, current, reserve
        self.source_ready, self.sign = source_ready, sign
        self.vm_deployment, self.vm_key, self.vm_send = vm_deployment, vm_key, vm_send
        self.post, self.run_key, self.regional = post, run_key, regional
        self.submit, self.timeout, self.clock = submit, timeout, monotonic
        self._busy = Lock()

    def check(self, g):
        require(type(g) is Grant and g.owner == self.actor and g.emergency is False
                and type(g.issue) is int and g.issue in (4, 25)
                and type(g.epoch) is int and g.epoch > 0 and self.current(g.issue) == g)

    def qualify(self, grant, **options):
        require(self._busy.acquire(blocking=False))
        try:
            end = self.clock() + self.timeout
            self.check(grant)
            signed, receipts = {}, []
            lock = Lock()

            def capture(binding):
                def exchange(batch, seconds):
                    self.check(grant)
                    require(batch.grant == grant)
                    result = binding.exchange(batch, seconds)
                    with lock:
                        require(batch.route not in signed)
                        signed[batch.route] = result
                    return result
                return replace(binding, exchange=exchange)

            def local(batch, guard, deadline):
                receipt = native(batch, guard, deadline)
                receipts.append(receipt)
                return receipt

            vm = PairedVM(self.vm_deployment, self.vm_key, self.sign, self.vm_send)
            run = private_run(self.post.deployment, self.run_key, self.sign, run_wire(self.post))
            readers = compose(actor=self.actor, current=self.current, reserve=self.reserve,
                              source_ready=self.source_ready, vm=capture(vm.binding),
                              cloud_run=capture(run), regional=capture(self.regional),
                              local=local, timeout=end-self.clock())
            result = readers.qualify(grant, **options)
            self.check(grant)
            routes = {"vm4", "vm6", "cloud-run6"}
            if grant.issue == 25:
                routes.add("ph")
            require(signed.keys() == routes and len(receipts) == 1 and self.clock() < end)
            require(self.submit(grant, receipts[0], signed, end) is True)
            self.check(grant)
            require(self.clock() < end)
            return result
        finally:
            self._busy.release()
