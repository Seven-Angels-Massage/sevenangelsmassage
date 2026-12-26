"""Unordered, mixed-family inventory with multiple records per owner."""
from unittest import TestCase
from unittest.mock import patch

import ordinary_apex
import ordinary_state
import qualify_actions_shadow as shadow
import test_apex_switch as fixtures
import test_broker_integration_shadow as integration
from warm_provider_adapters import live_view


class ScaledSwitches(TestCase):
    def test_all_six_restore_both_provider_inventories(self):
        cf = {"A": ("104.21.65.87", "104.21.65.88"),
              "AAAA": ("2606:4700:3034::6815:4157", "2606:4700:3034::6815:4158")}
        bunny = {"A": tuple(f"84.17.46.{i}" for i in range(51, 55)),
                 "AAAA": tuple(f"2400:52e0:1a00::1307:{i}" for i in (1, 2, 3))}
        addresses = ([f"216.24.57.{i}" for i in range(2, 7)] +
                     [f"2604:2dc0:100:307b::{i}" for i in range(2, 6)])

        def populate(data):
            for i, ip in enumerate(addresses):
                row = fixtures.row(ip, f"Synthetic {i}")
                data["cf"].append(dict(row, id=f"{i + 101:032x}"))
                data["ds"][row["type"]]["records"].append(ip)
            for snapshot in data["ds"].values():
                snapshot["records"].sort()
            rows = ordinary_apex.inventory_rows(data["cf"])
            ordinary = ordinary_apex.ordinary(rows)
            self.assertNotEqual(list(ordinary), sorted(ordinary))
            data["recovery"] = ordinary_state.initial([r for _, r in ordinary.values()])

        class MixedSink(integration.Sink):
            def __init__(self, path):
                super().__init__(path)
                self.access(populate, write=True)

        case = shadow.IntegratedActions("switches")
        self.addCleanup(case.doCleanups)
        with patch.object(fixtures.SwitchTests, "cf", cf), \
             patch.object(fixtures.SwitchTests, "bunny", bunny), \
             patch.object(shadow.fixture, "Sink", MixedSink):
            case.setUp()
            before = case.sink.snapshot()
            inventory = live_view(case.sink.source())
            recovery = case.sink.recovery()[0]
            self.assertEqual([len(before[k].records) for k in ("A", "AAAA")], [14, 10])
            case.switches()
            for kind in ("A", "AAAA"):
                self.assertEqual(before[kind].records, case.sink.snapshot()[kind].records)
            self.assertEqual(inventory, live_view(case.sink.source()))
            self.assertEqual(recovery, case.sink.recovery()[0])
            self.assertEqual(len(case.acks), 14)
