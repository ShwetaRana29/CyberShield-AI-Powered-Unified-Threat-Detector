import json
import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi import HTTPException

from app.api.v1.endpoints.ai import (
    ai_batch_triage,
    ai_copilot,
    ai_investigate,
    ai_status,
    export_report,
)
from app.api.v1.endpoints.history import analytics_summary, list_history, purge_history
from app.schemas.ai import (
    AIConfigOverride,
    AIInvestigateRequest,
    BatchItemInput,
    BatchTriageRequest,
    CopilotRequest,
    ReportExportRequest,
)
from app.services.ai_agent import extract_iocs, investigate_threat
from app.services.batch_service import parse_csv_to_batch_items, run_batch_triage
from app.services.copilot_service import run_copilot_chat
from app.services.report_service import generate_incident_report


class TestAIAutomation(unittest.TestCase):
    def setUp(self):
        self.tmp_db = os.path.join(tempfile.gettempdir(), "cybershield_test_ai.db")
        self.db_patch = patch("app.core.config.settings.CYBERSHIELD_DB_PATH", self.tmp_db)
        self.db_patch.start()
        purge_history()

    def tearDown(self):
        self.db_patch.stop()
        if os.path.exists(self.tmp_db):
            try:
                os.remove(self.tmp_db)
            except OSError:
                pass

    def test_ioc_extraction(self):
        text = (
            "URGENT from Infosys Limited (CIN L85110KA1981PLC013115): "
            "Pay ₹1,500 registration fee at http://bit.ly/fast-job or email fake.hr@gmail.com. "
            "Contact Telegram @scam_hr_2026."
        )
        iocs = extract_iocs(text)
        self.assertIn("http://bit.ly/fast-job", iocs.urls)
        self.assertIn("fake.hr@gmail.com", iocs.emails)
        self.assertIn("@scam_hr_2026", iocs.messaging_handles)
        self.assertIn("L85110KA1981PLC013115", iocs.cin_numbers)
        self.assertTrue(any("1,500" in p or "registration fee" in p.lower() for p in iocs.payment_mentions))

    def test_autonomous_investigation_job_scam_chain(self):
        req = AIInvestigateRequest(
            raw_input=(
                "Urgent hiring! Direct selection with no interview required at Instant Global Tech Services. "
                "Pay ₹1,500 refundable registration fee at http://bit.ly/quick-tech-jobs. "
                "Contact recruiter@gmail.com on Telegram @quickhr."
            )
        )
        res = investigate_threat(req)
        self.assertEqual(res.primary_vector, "internship")
        self.assertIn("url", res.detected_vectors)
        self.assertGreaterEqual(res.score, 65)
        self.assertEqual(res.label, "DANGEROUS")
        self.assertIn(res.triage_priority, ("P1-CRITICAL", "P2-HIGH"))
        self.assertIn("Advance-Fee / Financial Fraud", res.tactics_detected)
        self.assertGreaterEqual(len(res.agent_steps), 4)
        self.assertGreaterEqual(len(res.playbook), 2)

    def test_autonomous_investigation_safe_mca_offer(self):
        req = AIInvestigateRequest(
            raw_input=(
                "Internship offer from Infosys Limited (https://www.infosys.com/careers). "
                "Recruiter: campus.hiring@infosys.com. Technical coding round and HR interview in Bengaluru."
            ),
            metadata={"company_name": "Infosys Limited"},
        )
        res = investigate_threat(req)
        self.assertEqual(res.primary_vector, "internship")
        self.assertLess(res.score, 30)
        self.assertEqual(res.label, "SAFE")
        self.assertEqual(res.triage_priority, "P4-LOW")

    def test_hybrid_llm_mocked_enrichment_and_fallback(self):
        mocked_json = {
            "executive_summary": "LLM verified multi-vector credential phishing campaign.",
            "additional_risk_signals": ["Subtle urgency framing around billing suspension."],
            "tailored_playbook": ["Revoke session tokens immediately.", "Report domain to registrar."],
            "score_adjustment": 5,
        }
        with patch("app.services.ai_agent.generate_structured_insight", return_value=(mocked_json, "hybrid_llm:gemini", True)):
            res = investigate_threat(
                AIInvestigateRequest(
                    raw_input="URGENT: Verify password at http://paypal-verify-login.xyz/auth",
                    ai_config=AIConfigOverride(provider="gemini", api_key="AIzaFakeKeyForTest"),
                )
            )
            self.assertTrue(res.llm_used)
            self.assertEqual(res.ai_mode, "hybrid_llm:gemini")
            self.assertIn("LLM verified", res.executive_summary)
            self.assertTrue(any(r.startswith("[AI]") for r in res.reasons))

    def test_batch_triage_prioritization_and_csv_parsing(self):
        csv_text = "content,type\nhttps://github.com/torvalds/linux,url\nhttp://secure-login-update-paypal.xyz/auth,url\n"
        items = parse_csv_to_batch_items(csv_text)
        self.assertEqual(len(items), 2)

        batch_res = run_batch_triage(BatchTriageRequest(items=items))
        self.assertEqual(batch_res.summary.total, 2)
        self.assertEqual(batch_res.summary.critical_or_high, 1)
        self.assertEqual(batch_res.summary.safe, 1)
        # Highest score sorted first
        self.assertGreaterEqual(batch_res.results[0].score, batch_res.results[1].score)

    def test_copilot_auto_investigates_pasted_scam(self):
        res = run_copilot_chat(
            CopilotRequest(
                message="Should I trust http://paypal-security-verify.xyz/login ?",
                auto_investigate=True,
            )
        )
        self.assertIsNotNone(res.auto_investigation)
        self.assertGreaterEqual(res.auto_investigation.score, 65)
        self.assertIn("DANGEROUS", res.reply)

    def test_copilot_reporting_guidance(self):
        res = run_copilot_chat(
            CopilotRequest(
                message="How do I report this job scam?",
                auto_investigate=False,
            )
        )
        self.assertIsNone(res.auto_investigation)
        self.assertIn("cybercrime.gov.in", res.reply)

    def test_report_export_markdown_and_json(self):
        inv = investigate_threat(
            AIInvestigateRequest(raw_input="http://secure-login-update-paypal.xyz/auth")
        ).model_dump()
        md = generate_incident_report(ReportExportRequest(format="markdown", investigation=inv))
        self.assertIn("# CyberShield Threat Intelligence Report", md["content"])
        self.assertIn("DANGEROUS", md["content"])

        js = generate_incident_report(ReportExportRequest(format="json", investigation=inv))
        parsed = json.loads(js["content"])
        self.assertEqual(parsed["investigation"]["label"], "DANGEROUS")

    def test_ai_and_history_endpoints_integration(self):
        status = ai_status()
        self.assertIn("ai_mode", status)

        inv_resp = ai_investigate(
            AIInvestigateRequest(raw_input="http://secure-login-update-paypal.xyz/auth")
        )
        self.assertGreaterEqual(inv_resp.score, 65)

        hist = list_history(limit=10)
        self.assertEqual(len(hist["items"]), 1)

        stats = analytics_summary()
        self.assertEqual(stats["total_scans"], 1)
        self.assertEqual(stats["dangerous_count"], 1)

        batch_resp = ai_batch_triage(
            BatchTriageRequest(bulk_text="https://github.com/torvalds/linux\nhttp://bit.ly/test-link")
        )
        self.assertEqual(batch_resp.summary.total, 2)

        cop_resp = ai_copilot(CopilotRequest(message="Draft a safe reply email", auto_investigate=False))
        self.assertIn("Subject:", cop_resp.reply)

        rep_resp = export_report(ReportExportRequest(format="markdown", investigation=inv_resp.model_dump()))
        self.assertEqual(rep_resp.status_code, 200)

        with self.assertRaises(HTTPException):
            ai_batch_triage(BatchTriageRequest(bulk_text="   "))


if __name__ == "__main__":
    unittest.main()
