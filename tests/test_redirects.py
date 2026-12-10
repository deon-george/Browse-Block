# Module 4 — strict redirect report schema.
import unittest
from backend.redirects import RedirectEvidence


class RedirectTests(unittest.TestCase):
    def test_chain(self):
        hop = {"from": "source.test", "to": "target.test", "at": 100,
               "type": "HTTP 302", "crossSite": True, "downgrade": False}
        data = dict(hops=[hop], known=False, probability=.4, interaction=True)
        self.assertEqual(RedirectEvidence(**data).summary(), {"domains": 2, "redirects": 1})
        for changes in (dict(hops=[]), dict(hops=[hop]*21), dict(probability=2),
                        dict(extra=True), dict(hops=[dict(hop, to="example.test/?q")])):
            with self.assertRaises(ValueError):
                RedirectEvidence(**(data | changes))
