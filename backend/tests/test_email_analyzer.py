import unittest
from app.services.email_analyzer import analyze_email_details

class TestEmailAnalyzer(unittest.TestCase):
    def test_legitimate_internal_email(self):
        text = "Hi team, please find the minutes of our quarterly review attached. Let me know if you have any questions."
        sender = "alice@company.com"
        result = analyze_email_details(text=text, sender=sender, subject="Quarterly Review Minutes")
        self.assertEqual(result["label"], "SAFE")
        self.assertLess(result["score"], 30)

    def test_phishing_account_suspension(self):
        text = "URGENT: Your bank account has been suspended due to unauthorized access. Click below within 24 hours to verify password and confirm your account."
        sender = "security-notice@gmail.com"
        result = analyze_email_details(text=text, sender=sender, subject="Immediate Action Required")
        self.assertEqual(result["label"], "DANGEROUS")
        self.assertGreaterEqual(result["score"], 65)
        self.assertIn("Impersonation hazard", " ".join(result["reasons"]))
        self.assertIn("urgency_triggers", result["evidence"])

    def test_dangerous_attachment_mention(self):
        text = "Please check the attached overdue invoice details in invoice_scan.exe"
        sender = "billing@unknown-supplier.com"
        result = analyze_email_details(text=text, sender=sender)
        self.assertTrue(result["evidence"].get("dangerous_attachment_syntax"))
        self.assertGreaterEqual(result["score"], 30)

if __name__ == "__main__":
    unittest.main()
