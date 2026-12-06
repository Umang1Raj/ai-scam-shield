import unittest

from app.core.ai.base import AIAnalysisOutput
from app.core.risk.engine import RiskAssessmentEngine
from app.core.scam_engine.impersonation_detector import ImpersonationDetector
from app.core.scam_engine.schemas import RedactionSummary


class TestImpersonationDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = ImpersonationDetector()

    def test_detects_all_five_impersonation_categories(self) -> None:
        cases = [
            (
                "FINANCIAL_IMPERSONATION",
                "PayPal Security: Your account is suspended. Verify your account and send OTP immediately.",
            ),
            (
                "GOVERNMENT_IMPERSONATION",
                "IRS Final Notice: Arrest warrant issued. Pay via wire transfer immediately.",
            ),
            (
                "WORKPLACE_IMPERSONATION",
                "Hi, I am the CEO. Keep this confidential and buy a gift card urgently.",
            ),
            (
                "SUPPORT_IMPERSONATION",
                "Microsoft Support: Install AnyDesk for remote access to fix your account immediately.",
            ),
            (
                "DELIVERY_IMPERSONATION",
                "DHL Express: Your parcel is held. Pay a customs fee immediately.",
            ),
        ]
        for expected_code, msg in cases:
            findings = self.detector.analyze(msg)
            codes = {f.code for f in findings}
            self.assertIn(expected_code, codes, msg=f"Failed for {expected_code}")
            self.assertEqual(findings[0].severity, "high")

    def test_detects_obfuscated_organization_names(self) -> None:
        findings = self.detector.analyze(
            "P@yPa1 alert: your account is suspended, send your OTP immediately."
        )
        self.assertIn("FINANCIAL_IMPERSONATION", {f.code for f in findings})

    def test_legitimate_messages_and_brand_mentions_ignored(self) -> None:
        benign_messages = [
            "Your monthly bank statement is now available in your portal.",
            "City Tax Department: Our office hours are Monday to Friday, 9am to 5pm.",
            "Hi team, your manager scheduled a normal project meeting for 3pm.",
            "Customer support here: thank you for your feedback on your recent ticket.",
            "UPS: Your package was delivered to your front porch today.",
            "I really like using PayPal and Amazon for online shopping.",
        ]
        for msg in benign_messages:
            self.assertEqual(self.detector.analyze(msg), [], msg=f"False positive on: {msg}")

    def test_risk_engine_integration_and_no_duplicate_evidence(self) -> None:
        findings = self.detector.analyze(
            "CEO & Finance Department: Buy a gift card and send OTP immediately."
        )
        self.assertEqual(len(findings), 1)  # WORKPLACE_IMPERSONATION deduplicated

        engine = RiskAssessmentEngine()
        ai_out = AIAnalysisOutput(
            verdict="safe",
            risk_score=10,
            summary="Reviewed.",
            evidence=[findings[0].description],
            recommended_actions=[],
        )
        res = engine.assess(ai_out, findings, RedactionSummary(), "gemini")
        self.assertNotEqual(res.verdict, "safe")
        self.assertGreaterEqual(res.risk_score, 45)
        self.assertEqual(len(res.evidence), 1)  # No duplicate evidence


if __name__ == "__main__":
    unittest.main()
