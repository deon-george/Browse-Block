# Module 6 — scoring bounds, corroboration and upload privacy.
import unittest
from types import SimpleNamespace
from backend.cryptojacking import assess


class MiningTest(unittest.TestCase):
    def test_correlation(self):
        report = SimpleNamespace(target="site.test", outcome="Detected", verdict="High Threat",
                                 evidence={"signals":{"inline":1,"pool":2}, "score":7})
        self.assertEqual(assess(report)["resourceHosts"], ["ws007.coinhive.com"])
        for evidence in ({"signals":{"worker":3,"wasm":3},"score":7},
                         {"signals":{"pool":1},"score":7},
                         {**report.evidence,"wallet":"private"}):
            with self.assertRaises(ValueError):
                assess(SimpleNamespace(**{**vars(report),"evidence":evidence}))

    def test_rule(self):
        report = SimpleNamespace(target="site.test", outcome="Blocked", verdict="High Threat", evidence={"ruleId":1})
        self.assertEqual(assess(report)["resourceHost"], "coinhive.com")
