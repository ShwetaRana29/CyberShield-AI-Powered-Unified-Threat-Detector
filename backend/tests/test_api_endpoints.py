import unittest

from app.main import root, health_redirect
from app.api.v1.endpoints.url import scan_url
from app.api.v1.endpoints.email import scan_email
from app.api.v1.endpoints.news import scan_news
from app.api.v1.endpoints.internship import scan_internship
from app.api.routes.url_scan import scan_url as legacy_scan_url
from app.schemas.common import (
    URLScanRequest,
    EmailScanRequest,
    NewsScanRequest,
    InternshipScanRequest,
)

class TestAPIEndpoints(unittest.TestCase):
    def test_root_endpoint(self):
        data = root()
        self.assertEqual(data["name"], "CyberShield")
        self.assertEqual(data["status"], "operational")
        self.assertEqual(data["documentation"], "/docs")

    def test_health_endpoint(self):
        data = health_redirect()
        self.assertEqual(data.status, "healthy")
        self.assertIn("url", data.active_scanners)
        self.assertIn("internship", data.active_scanners)

    def test_scan_url_v1(self):
        payload = URLScanRequest(url="https://secure-login-update-paypal.xyz/auth")
        response = scan_url(payload)
        self.assertEqual(response.scanner, "url")
        self.assertEqual(response.label, "DANGEROUS")
        self.assertGreaterEqual(response.score, 65)
        self.assertIsInstance(response.reasons, list)
        self.assertIsInstance(response.evidence, dict)

    def test_scan_email_v1(self):
        payload = EmailScanRequest(
            email_text="URGENT: Your account has been suspended. Click here to verify password.",
            sender="support@gmail.com"
        )
        response = scan_email(payload)
        self.assertEqual(response.scanner, "email")
        self.assertEqual(response.label, "DANGEROUS")
        self.assertGreaterEqual(response.score, 65)

    def test_scan_news_v1(self):
        payload = NewsScanRequest(text="Sensational news text with clickbait phrases.")
        response = scan_news(payload)
        self.assertEqual(response.scanner, "news")
        self.assertIn(response.label, ["LIKELY-CREDIBLE", "SUSPICIOUS", "FAKE-RISK"])

    def test_scan_internship_v1(self):
        payload = InternshipScanRequest(
            company_name="Infosys Limited",
            website="https://infosys.com",
            recruiter_email="hr@infosys.com",
            title="Software Engineer Intern",
            description="Internship opening in Bengaluru",
            asks_for_payment=False
        )
        response = scan_internship(payload)
        self.assertEqual(response.scanner, "internship")
        self.assertEqual(response.label, "SAFE")
        self.assertEqual(response.evidence["mca_status"], "VERIFIED_ACTIVE")

    def test_legacy_route_compatibility(self):
        payload = URLScanRequest(url="https://github.com")
        response = legacy_scan_url(payload)
        self.assertEqual(response.scanner, "url")
        self.assertEqual(response.label, "SAFE")

if __name__ == "__main__":
    unittest.main()
