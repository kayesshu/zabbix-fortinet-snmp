"""Conservative PoE module selection independent of the core template."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from probe import MODELS, assess_poe


class PoETests(unittest.TestCase):
    def check(self, model, state, budget):
        report = {
            "modelName": MODELS.get("1.3.6.1.4.1.12356.106.1." + model),
            "groups": {
                "poe": {"candidate": True, "complete": 2},
                "power": {"candidate": budget},
            },
        }
        assess_poe(report, {"1.1": "INTEGER: 1", "1.2": state})
        return report["groups"]

    def test_non_poe_model(self):
        groups = self.check("12410", "INTEGER: 1", False)
        self.assertEqual(groups["poe"]["reason"], "nonPoEModel")
        self.assertEqual(groups["poe"]["complete"], 2)
        self.assertFalse(groups["poe"]["candidate"])
        self.assertFalse(groups["power"]["candidate"])

    def test_disabled_unknown(self):
        ports = self.check("9999", "INTEGER: 1", False)["poe"]
        self.assertFalse(ports["candidate"])
        self.assertEqual(ports["reason"], "allDisabledNoBudget")

    def test_disabled_with_budget(self):
        ports = self.check("1102", "INTEGER: 1", True)["poe"]
        self.assertTrue(ports["candidate"])
        self.assertTrue(ports["allDisabled"])

    def test_active_without_budget(self):
        self.assertTrue(self.check("12411", "INTEGER: 3", False)["poe"]["candidate"])

    def test_nonstandard_status(self):
        self.assertFalse(self.check("9999", "INTEGER: 0", True)["poe"]["candidate"])
