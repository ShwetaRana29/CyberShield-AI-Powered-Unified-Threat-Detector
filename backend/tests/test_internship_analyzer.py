import unittest
from app.schemas.common import InternshipScanRequest
from app.services.internship_analyzer import analyze_internship_details

class TestInternshipAnalyzer(unittest.TestCase):
    def test_verified_legitimate_internship(self):
        payload = InternshipScanRequest(
            company_name="Infosys Limited",
            website="https://www.infosys.com/careers",
            recruiter_email="campus.hiring@infosys.com",
            title="Software Engineering Intern",
            description="6 months software development internship for final year computer science students.",
            stipend="₹25,000 / month",
            location="Bengaluru",
            asks_for_payment=False
        )
        result = analyze_internship_details(payload)
        self.assertEqual(result["label"], "SAFE")
        self.assertLess(result["score"], 30)
        self.assertEqual(result["evidence"]["mca_status"], "VERIFIED_ACTIVE")
        self.assertTrue(result["evidence"]["mca_record"]["verified"])

    def test_advance_fee_scam_demands_deposit(self):
        payload = InternshipScanRequest(
            company_name="Quick Tech Solutions",
            website="http://bit.ly/quick-careers",
            recruiter_email="quicktech.hr@gmail.com",
            title="Remote Data Entry Intern",
            description="Immediate joining. No interview. Guaranteed job. Pay refundable registration fee of 1500 to secure your seat. Contact on telegram @quickhr",
            stipend="₹40,000 / week",
            location="Remote",
            asks_for_payment=True
        )
        result = analyze_internship_details(payload)
        self.assertEqual(result["label"], "DANGEROUS")
        self.assertGreaterEqual(result["score"], 65)
        self.assertTrue(result["evidence"]["demands_payment"])
        self.assertIn("CRITICAL RED FLAG", " ".join(result["reasons"]))
        self.assertIn("off_platform_channels", result["evidence"])

    def test_corporate_impersonation_with_gmail(self):
        payload = InternshipScanRequest(
            company_name="Tata Consultancy Services Limited",
            website="https://www.tcs.com",
            recruiter_email="tcs.campus.recruiter2026@gmail.com",
            title="Graduate Trainee",
            description="Standard graduate trainee role for engineering graduates.",
            asks_for_payment=False
        )
        result = analyze_internship_details(payload)
        self.assertIn("free personal email", " ".join(result["reasons"]))
        self.assertGreaterEqual(result["score"], 25)

if __name__ == "__main__":
    unittest.main()
