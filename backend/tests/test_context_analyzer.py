import unittest

from app.core.scam_engine.context_analyzer import ContextAnalyzer


class TestContextAnalyzer(unittest.TestCase):
    def setUp(self) -> None:
        self.analyzer = ContextAnalyzer()

    def test_detects_delivery_fee_context_inconsistency(self) -> None:
        findings = self.analyzer.analyze(
            "UPS Notice: Package delivery failed. Pay a $2 redelivery processing fee now."
        )
        self.assertEqual([f.code for f in findings], ["DELIVERY_FEE_CONTEXT_INCONSISTENCY"])
        self.assertEqual(findings[0].severity, "high")

    def test_detects_support_recovery_context_inconsistency(self) -> None:
        findings = self.analyzer.analyze(
            "Account Recovery Team: Share your 6-digit recovery code to prevent account termination."
        )
        self.assertIn("SUPPORT_RECOVERY_CONTEXT_INCONSISTENCY", {f.code for f in findings})

    def test_detects_advance_fee_investment_scam(self) -> None:
        findings = self.analyzer.analyze(
            "Exclusive investment: Guaranteed 40% weekly return. Deposit via crypto wallet now."
        )
        self.assertEqual([f.code for f in findings], ["ADVANCE_FEE_OR_INVESTMENT_SCAM"])

    def test_ignores_benign_delivery_and_support_messages(self) -> None:
        for msg in (
            "UPS: Your package was delivered to your front porch today.",
            "Customer support here: thank you for your feedback on your recent ticket.",
            "Reminder: The annual tax filing deadline is April 15.",
        ):
            self.assertEqual(self.analyzer.analyze(msg), [])

    def test_job_advance_fee_detection_and_benign_job_ad(self) -> None:
        scam1 = self.analyzer.analyze(
            "Part-time job offer: Earn Rs 3,000/day. Deposit Rs 500 registration fee first."
        )
        self.assertIn("JOB_ADVANCE_FEE_SCAM", {f.code for f in scam1})

        scam2 = self.analyzer.analyze(
            "HR Recruiter: You are shortlisted! Pay a refundable $50 onboarding processing fee."
        )
        self.assertIn("JOB_ADVANCE_FEE_SCAM", {f.code for f in scam2})

        benign_job = self.analyzer.analyze(
            "We are hiring a backend engineer for our remote team. Apply on our careers page."
        )
        self.assertEqual(benign_job, [])

    def test_otp_forwarding_detection_and_benign_warning(self) -> None:
        scam1 = self.analyzer.analyze(
            "WhatsApp Verification: Hi, I accidentally sent my 6-digit recovery code to your number, please forward it."
        )
        self.assertIn("OTP_TAKEOVER_REQUEST", {f.code for f in scam1})

        scam2 = self.analyzer.analyze(
            "Hey, I'm locked out of my account, can you send me the recovery code you just got?"
        )
        self.assertIn("OTP_TAKEOVER_REQUEST", {f.code for f in scam2})

        benign_warning = self.analyzer.analyze(
            "Security Alert: Never share your 6-digit OTP or verification code with anyone."
        )
        self.assertEqual(benign_warning, [])


if __name__ == "__main__":
    unittest.main()
