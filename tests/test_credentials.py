"""Module 3 — offline reputation, brand, suffix and evidence validation checks."""
import unittest
import importlib.util
import gzip
import tempfile
from pathlib import Path

from pydantic import ValidationError

from backend import credentials


class CredentialAssessmentTest(unittest.TestCase):
    def evidence(self, **updates):
        data = dict(pageHost='login.github-support.example.com', destinationHost='collector.example.net',
                    relationship='Cross site', brand='GitHub', method='post', brandMismatch=True,
                    knownPhishing=False, password=True, otpField=False, username=True, loginButton=True,
                    modal=False, popup=False, actionChanged=False, insecure=False,
                    badTarget=False, getPassword=False)
        data.update(updates)
        return credentials.Evidence.model_validate(data)

    def test_domain_and_brand_assessment(self):
        self.assertEqual(credentials.registrable('a.b.co.uk'), 'b.co.uk')
        self.assertEqual(credentials.registrable('a.github.io'), 'a.github.io')
        result = credentials.assess(self.evidence(brandMismatch=False, relationship='Same site'))
        self.assertEqual(result['relationship'], 'Cross site')
        self.assertTrue(result['brandMismatch'])
        self.assertEqual(result['verdict'], 'High Threat')
        self.assertEqual(result['reputation'], 'Unknown')
        self.assertEqual(credentials.assess(self.evidence(pageHost='github.com', destinationHost='github.com'))['brandMismatch'], False)
        code_only = self.evidence(password=False, otpField=True, username=False)
        self.assertEqual(credentials.assess(code_only)['verdict'], 'High Threat')

    def test_local_intelligence_and_private_fields(self):
        for index in (0, 31, 63):
            listed_host = next(iter(credentials.load_known_shard(index)))
            self.assertTrue(credentials.is_known_phishing(listed_host))
        self.assertFalse(credentials.is_known_phishing('github.com'))
        self.assertEqual(credentials.assess(self.evidence(destinationHost=listed_host))['reputation'], 'Listed phishing host')
        listed_form = self.evidence(pageHost=listed_host, destinationHost=listed_host,
                                    brand=None, brandMismatch=False)
        self.assertEqual(credentials.assess(listed_form)['verdict'], 'High Threat')
        with self.assertRaises(ValidationError):
            self.evidence(passwordValue='secret')
        with self.assertRaises(ValidationError):
            self.evidence(pageHost='https://example.com/path?otp=123')
        with self.assertRaises(ValidationError):
            self.evidence(brand='Untrusted text from a page')

    def test_import_rejects_urls_ips_and_malformed_hosts(self):
        script = Path(__file__).resolve().parents[1] / 'scripts/import-phishing-hosts.py'
        spec = importlib.util.spec_from_file_location('credential_import', script)
        importer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(importer)
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            source = base / 'sample.lst'
            source.write_text('Bad.Example.com\nbad.example.com.\nhttps://evil.example/path\n'
                              '127.0.0.1\nnot_a_host.example\n', encoding='utf-8')
            result = importer.build(source, base / 'output')
            self.assertEqual(result['sourceLines'], 5)
            self.assertEqual(result['rejectedLines'], 3)
            self.assertEqual(result['uniqueHosts'], 1)
            with gzip.open(base / 'output' / f'{importer.shard("bad.example.com"):02x}.txt.gz', 'rt') as shard:
                self.assertIn('bad.example.com', shard.read())


if __name__ == '__main__':
    unittest.main()
