import unittest

from app.core.scam_engine.message_analyzer import MessageHeuristicAnalyzer


class TestMessageHeuristicAnalyzer(unittest.TestCase):
    def setUp(self) -> None:
        self.analyzer = MessageHeuristicAnalyzer()

    def test_urgency_phishing_language(self) -> None:
        findings = self.analyzer.analyze(
            "Your account has been suspended. Act now and verify within 24 hours."
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].code, "URGENCY_TACTIC")
        self.assertEqual(findings[0].severity, "medium")

    def test_prize_and_lottery_lures(self) -> None:
        findings = self.analyzer.analyze(
            "Congratulations! You won a crypto giveaway. Claim your prize today."
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].code, "PRIZE_OR_FINANCIAL_LURE")
        self.assertEqual(findings[0].severity, "medium")

    def test_credential_harvesting_otp_and_banking(self) -> None:
        findings = self.analyzer.analyze(
            "Please reply with your OTP, CVV, and bank account number to unlock."
        )
        codes = {f.code for f in findings}
        self.assertIn("CREDENTIAL_OR_PAYMENT_REQUEST", codes)
        cred = next(f for f in findings if f.code == "CREDENTIAL_OR_PAYMENT_REQUEST")
        self.assertEqual(cred.severity, "high")

    def test_benign_conversational_message_has_no_findings(self) -> None:
        findings = self.analyzer.analyze(
            "Hey, are we still meeting for coffee at 4pm tomorrow?"
        )
        self.assertEqual(findings, [])

    def test_combined_scam_signals(self) -> None:
        findings = self.analyzer.analyze(
            "URGENT: Congratulations, you won! Send your OTP immediately."
        )
        codes = {f.code for f in findings}
        self.assertEqual(
            codes,
            {"URGENCY_TACTIC", "PRIZE_OR_FINANCIAL_LURE", "CREDENTIAL_OR_PAYMENT_REQUEST"},
        )

    def test_impersonation_scenarios_against_current_rules(self) -> None:
        # Bank impersonation with credential/urgency cues
        bank_findings = self.analyzer.analyze(
            "Chase Bank Alert: Your account is suspended. Confirm your bank account and act now."
        )
        self.assertEqual(
            {f.code for f in bank_findings},
            {"CREDENTIAL_OR_PAYMENT_REQUEST", "URGENCY_TACTIC", "FINANCIAL_IMPERSONATION"},
        )

        # Government impersonation with urgency/payment cues
        gov_findings = self.analyzer.analyze(
            "IRS Final Warning: settle your tax balance via wire transfer."
        )
        self.assertEqual(
            {f.code for f in gov_findings},
            {"URGENCY_TACTIC", "CREDENTIAL_OR_PAYMENT_REQUEST", "GOVERNMENT_IMPERSONATION"},
        )

        # CEO impersonation with wire transfer cue
        ceo_findings = self.analyzer.analyze(
            "Hi, this is the CEO. Please send a wire transfer immediately."
        )
        self.assertEqual(
            {f.code for f in ceo_findings},
            {"CREDENTIAL_OR_PAYMENT_REQUEST", "URGENCY_TACTIC", "WORKPLACE_IMPERSONATION"},
        )

        # Pure fake customer support without implemented keywords (known gap)
        support_findings = self.analyzer.analyze(
            "Microsoft Support: your subscription has expired, call our helpline."
        )
        self.assertEqual(support_findings, [])

    def test_legitimate_bank_and_gov_mention_has_no_findings(self) -> None:
        findings = self.analyzer.analyze(
            "I stopped by the bank and the DMV earlier today to renew my ID."
        )
        self.assertEqual(findings, [])

    def test_benign_verify_banking_gov_and_event_messages(self) -> None:
        benign_samples = [
            "Please verify the meeting notes before Friday.",
            "Your monthly bank statement is ready to view in your portal.",
            "City Hall: scheduled water maintenance this Sunday morning.",
            "Our team won the regional hackathon! Join the celebration.",
        ]
        for msg in benign_samples:
            self.assertEqual(self.analyzer.analyze(msg), [])

    def test_urgent_in_work_context_triggers_urgency_tactic(self) -> None:
        # Documents current behavior: standalone 'urgent' triggers URGENCY_TACTIC (medium)
        findings = self.analyzer.analyze("Urgent: can you review my pull request before 5pm?")
        self.assertEqual([f.code for f in findings], ["URGENCY_TACTIC"])

    def test_bank_account_false_positive_regression(self) -> None:
        for benign in (
            "Dividend of Rs 450 credited to your linked bank account.",
            "I need to check my bank account balance before booking the flight.",
            "Paid Rs 350 to Coffee House via UPI. Ref: 412345678901.",
        ):
            self.assertEqual(self.analyzer.analyze(benign), [], msg=f"False positive on: {benign}")

        # Genuine banking scams must still be detected
        scam = self.analyzer.analyze(
            "Chase Bank Alert: Confirm your bank account and OTP immediately."
        )
        self.assertIn("CREDENTIAL_OR_PAYMENT_REQUEST", {f.code for f in scam})
        self.assertIn("FINANCIAL_IMPERSONATION", {f.code for f in scam})


if __name__ == "__main__":
    unittest.main()
