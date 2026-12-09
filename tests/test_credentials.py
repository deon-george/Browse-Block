"""Module 3 — offline reputation, brand, suffix and evidence validation checks."""
import unittest
from unittest.mock import patch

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
        with patch.dict(credentials.INTELLIGENCE, knownPhishingHosts=['collector.example.net']):
            self.assertEqual(credentials.assess(self.evidence())['reputation'], 'Known phishing')
        with self.assertRaises(ValidationError):
            self.evidence(passwordValue='secret')
        with self.assertRaises(ValidationError):
            self.evidence(pageHost='https://example.com/path?otp=123')
        with self.assertRaises(ValidationError):
            self.evidence(brand='Untrusted text from a page')


if __name__ == '__main__':
    unittest.main()
