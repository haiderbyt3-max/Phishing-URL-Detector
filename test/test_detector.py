
import unittest
from phishing_detector import PhishingURLDetector


class TestPhishingURLDetector(unittest.TestCase):

    def setUp(self):
        self.detector = PhishingURLDetector()

    def test_valid_https_url(self):
        result = self.detector.analyze_url("https://example.com")
        self.assertTrue(result["valid"])

    def test_valid_http_url(self):
        result = self.detector.analyze_url("http://example.com")
        self.assertTrue(result["valid"])

    def test_invalid_url(self):
        result = self.detector.analyze_url("not-a-valid-url")
        self.assertFalse(result["valid"])

    def test_ip_address_url(self):
        result = self.detector.analyze_url("http://192.0.2.1/login")
        self.assertTrue(result["valid"])

    def test_suspicious_keyword(self):
        result = self.detector.analyze_url(
            "http://example.com/verify-account"
        )
        self.assertIn("risk_score", result)
        self.assertGreaterEqual(result["risk_score"], 0)

    def test_risk_score_range(self):
        result = self.detector.analyze_url("https://example.com")
        self.assertGreaterEqual(result["risk_score"], 0)
        self.assertLessEqual(result["risk_score"], 100)

    def test_risk_level_exists(self):
        result = self.detector.analyze_url("https://example.com")
        self.assertIn(
            result["risk_level"],
            ["LOW RISK", "SUSPICIOUS", "HIGH RISK"]
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
