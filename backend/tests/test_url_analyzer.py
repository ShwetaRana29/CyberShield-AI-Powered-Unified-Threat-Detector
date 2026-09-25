import unittest
from app.services.url_analyzer import analyze_url_details

class TestURLAnalyzer(unittest.TestCase):
    def test_legitimate_https_url(self):
        result = analyze_url_details("https://github.com/torvalds/linux")
        self.assertEqual(result["label"], "SAFE")
        self.assertLess(result["score"], 30)
        self.assertTrue(result["evidence"].get("https_enabled"))

    def test_insecure_http_url(self):
        result = analyze_url_details("http://example-test-site.org/index.html")
        self.assertIn("URL does not use HTTPS", " ".join(result["reasons"]))
        self.assertGreaterEqual(result["score"], 20)

    def test_direct_ip_url(self):
        result = analyze_url_details("http://192.168.1.100/admin/login")
        self.assertTrue(result["evidence"].get("is_ip_address"))
        self.assertGreaterEqual(result["score"], 35)

    def test_punycode_homograph(self):
        result = analyze_url_details("https://xn--pple-43d.com/store")
        self.assertTrue(result["evidence"].get("punycode_detected"))
        self.assertGreaterEqual(result["score"], 30)

    def test_url_shortener(self):
        result = analyze_url_details("https://bit.ly/claim-free-prize-now")
        self.assertTrue(result["evidence"].get("is_shortener"))
        self.assertGreaterEqual(result["score"], 25)

    def test_brand_phishing_spoofing(self):
        result = analyze_url_details("https://paypal-verify-account-update.xyz/login")
        self.assertEqual(result["label"], "DANGEROUS")
        self.assertGreaterEqual(result["score"], 65)
        self.assertIn("Targeted brand spoofing", " ".join(result["reasons"]))

if __name__ == "__main__":
    unittest.main()
