import unittest
from detector import train_model, analyze_email

class DetectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = train_model()
    def test_risk_order(self):
        safe = analyze_email(self.model, body='University library opening hours this week')
        risky = analyze_email(self.model, body='Urgent account suspended verify your account password immediately http://192.0.2.1/example')
        self.assertGreater(risky['risk_score'], safe['risk_score'])
        self.assertTrue(0 <= risky['risk_score'] <= 100)
        self.assertIn('IP-address URL', [s['signal'] for s in risky['signals']])
    def test_empty(self):
        with self.assertRaises(ValueError):
            analyze_email(self.model)
    def test_attachment(self):
        r = analyze_email(self.model, body='Please review', attachments='document.exe')
        self.assertIn('Potentially risky attachment extension', [s['signal'] for s in r['signals']])
    def test_malformed_url(self):
        r = analyze_email(self.model, body='Example http://[bad')
        self.assertIn('Malformed URL', [s['signal'] for s in r['signals']])

if __name__ == '__main__':
    unittest.main()
