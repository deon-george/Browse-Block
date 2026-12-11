# Module 5 — backend correlation and bounded report evidence.
import unittest
from types import SimpleNamespace
from backend.clickjacking import assess


class ClickjackingTest(unittest.TestCase):
    def test_layout(self):
        report = SimpleNamespace(target="news.example", outcome="Detected", verdict="High Threat",
                                 evidence=dict(destinationHost="another.test", layout="Nearly transparent",
                                               size="Regular", positioned=True, elevated=True, overlap=True))
        self.assertEqual(assess(report), dict(relationship="Cross site", reputation="Unknown", embeddedContent="Unknown"))
        report.evidence["url"] = "private"
        with self.assertRaises(ValueError):
            assess(report)

    def test_block(self):
        report = SimpleNamespace(target="news.example", outcome="Blocked", verdict="High Threat",
                                 evidence=dict(destinationHost="metamask-etc.com", ruleId=1))
        self.assertEqual(assess(report)["reputation"], "Listed")
