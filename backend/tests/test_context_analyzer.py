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
        self.assertEqual([f.code for f in findings], ["SUPPORT_RECOVERY_CONTEXT_INCONSISTENCY"])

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


if __name__ == "__main__":
    unittest.main()
