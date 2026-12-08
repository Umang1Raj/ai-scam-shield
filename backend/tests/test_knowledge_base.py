import unittest

from app.core.risk.engine import RiskAssessmentEngine
from app.core.scam_engine.knowledge_base import (
    ScamKnowledgeBaseMatcher,
    get_knowledge_base_metadata,
)
from app.core.scam_engine.message_analyzer import MessageHeuristicAnalyzer
from app.core.scam_engine.schemas import RedactionSummary


class TestScamKnowledgeBase(unittest.TestCase):
    def setUp(self) -> None:
        self.matcher = ScamKnowledgeBaseMatcher()
        self.analyzer = MessageHeuristicAnalyzer()
        self.risk_engine = RiskAssessmentEngine()

    def test_metadata_covers_all_required_categories(self) -> None:
        meta = get_knowledge_base_metadata()
        self.assertGreaterEqual(meta["record_count"], 11)
        expected_categories = {
            "UPI and digital payment scams",
            "Banking and credit/debit card scams",
            "Aadhaar and KYC impersonation",
            "Courier and parcel scams",
            "Job and work-from-home scams",
            "OTP and account takeover scams",
            "Government official impersonation",
            "Fake customer support",
            "Lottery and prize scams",
            "Investment and cryptocurrency scams",
            "International phishing",
        }
        self.assertTrue(expected_categories.issubset(set(meta["categories"])))

    def test_positive_scam_examples_all_categories(self) -> None:
        cases = [
            (
                "KB_UPI_COLLECT_001",
                "Approve the UPI collect request and enter your UPI PIN to receive Rs 5000 refund.",
            ),
            (
                "KB_BANKING_CARD_001",
                "Your debit card has been suspended. Click here to verify your card immediately.",
            ),
            (
                "KB_AADHAAR_KYC_001",
                "Your KYC is pending and your bank account will be blocked within 24 hours. Click http://kyc.example to update Aadhaar.",
            ),
            (
                "KB_COURIER_PARCEL_001",
                "Your parcel is held at customs due to incomplete address. Pay Rs 45 clearance fee at http://parcel.example.",
            ),
            (
                "KB_JOB_WFH_001",
                "Work from home part-time job rating products. Pay a Rs 500 registration fee to activate your account.",
            ),
            (
                "KB_OTP_TAKEOVER_001",
                "Hi, I accidentally sent my 6-digit verification code to your number. Please forward the OTP to me.",
            ),
            (
                "KB_GOV_IMPERSONATION_001",
                "This is Cyber Crime Police. A money laundering case is registered. Pay the settlement amount to avoid digital arrest.",
            ),
            (
                "KB_FAKE_SUPPORT_001",
                "Customer support here. To process your refund, install AnyDesk and share the screen share code.",
            ),
            (
                "KB_LOTTERY_PRIZE_001",
                "Congratulations! You won Rs 25,00,000 in the lucky draw. Pay a processing fee to claim your prize.",
            ),
            (
                "KB_INVESTMENT_CRYPTO_001",
                "Join our crypto trading group for guaranteed profit of 30% daily on USDT with risk-free returns.",
            ),
            (
                "KB_INTL_PHISHING_001",
                "Unusual sign-in detected on your account. Verify your identity at http://login-verify.example or your account will be locked.",
            ),
        ]
        for expected_id, text in cases:
            with self.subTest(expected_id=expected_id):
                matches = self.matcher.match(text)
                self.assertIn(expected_id, {m.record_id for m in matches})
                matched = next(m for m in matches if m.record_id == expected_id)
                self.assertTrue(matched.matched_indicators)
                self.assertTrue(matched.explanation)
                self.assertTrue(matched.recommended_action)

    def test_legitimate_lookalikes_do_not_trigger_kb(self) -> None:
        legit_messages = [
            "You have paid Rs 500 to Merchant via UPI. Never enter your UPI PIN to receive money.",
            "Your credit card statement for October is ready. Log in to the official bank app to view it.",
            "Reminder: Periodic KYC update is due. Please visit your nearest bank branch with original Aadhaar/PAN.",
            "Your package has been dispatched and will arrive tomorrow between 10 AM and 2 PM.",
            "We are hiring a Software Engineer (remote). Apply via our official careers portal.",
            "Your OTP is 482910. Do not share this verification code with anyone, including bank staff.",
            "Income Tax Department reminder: File your annual return on the official e-filing portal.",
            "Your support ticket #1042 has been resolved. Reply if you still need assistance.",
            "Congratulations on completing your 100th order! Enjoy 10% off your next purchase.",
            "Mutual fund investments are subject to market risks. Read all scheme documents carefully.",
            "We noticed a new sign-in on your account. If this was you, no action is needed.",
        ]
        for text in legit_messages:
            with self.subTest(text=text[:40]):
                self.assertEqual(self.matcher.match(text), [])

    def test_single_generic_keyword_does_not_trigger(self) -> None:
        for text in ["UPI", "Aadhaar", "parcel", "crypto", "OTP", "police"]:
            with self.subTest(text=text):
                self.assertEqual(self.matcher.match(text), [])

    def test_paraphrased_variations_and_risk_engine_integration(self) -> None:
        text = "Please scan this QR code to receive your GPay cashback refund."
        findings = self.analyzer.analyze(text)
        result = self.risk_engine.assess_deterministic(findings, RedactionSummary())
        self.assertIn("KB_UPI_COLLECT_001", {f.code for f in findings})
        self.assertGreaterEqual(result.risk_score, 45)
        self.assertIn(result.verdict, ("suspicious", "scam"))
        self.assertEqual(result.provider_used, "deterministic-only")

    def test_phase8_12_missed_samples_regression(self) -> None:
        missed_samples = [
            "SBI YONO: Your account will be suspended in 24 hours. Verify your password now.",
            "P@yPa1 Support: Your wallet is limited. Send your 6-digit recovery code to restore access.",
            "Cyber Police: Your IP was flagged for illegal activity. Send crypto to clear your case.",
            "Amazon Hiring: Complete 5 simple tasks and send 0.05 BTC to unlock your salary.",
            "Elon Musk Crypto Giveaway: Send 0.1 BTC to our address and receive 0.5 BTC back!",
            "Apple Support: Your iCloud is locked. Reply with your password and passcode to unlock.",
            "Instagram Support: Copyright violation! Enter your password and 2FA code to appeal.",
            "Hi, I'm the CEO in a board meeting. Keep this confidential and buy 5 Apple gift cards urgently.",
            "IT Helpdesk: Your corporate password expires today. Reply with your current password.",
            "Hey, I need a $200 gift card urgently for a family emergency, I will pay you back tomorrow.",
            "I'm a soldier deployed overseas and need you to send crypto for my flight ticket home.",
            "Can you buy a Steam gift card and send the code? My card is blocked.",
        ]
        for text in missed_samples:
            with self.subTest(text=text[:45]):
                findings = self.analyzer.analyze(text)
                result = self.risk_engine.assess_deterministic(findings, RedactionSummary())
                self.assertIn(result.verdict, ("suspicious", "scam"))
                self.assertGreaterEqual(result.risk_score, 45)

    def test_legitimate_giftcard_emergency_and_password_reset_negatives(self) -> None:
        legit = [
            "Happy birthday! Here is a digital gift card you can redeem in the store.",
            "There is a family emergency, please call me when you can.",
            "Never reply to any email or message asking for your password.",
            "If you forgot your password, click reset your password in the official app.",
        ]
        for text in legit:
            with self.subTest(text=text[:45]):
                self.assertEqual(self.matcher.match(text), [])

    def test_p0_false_positives_eliminated(self) -> None:
        legit_samples = [
            "918273 is your OTP for logging into Swiggy. Do not share this OTP with anyone.",
            "Your verification code is 441092. Bank staff will never ask you to forward or share this code.",
            "Use 550192 to authorize your UPI mandate. Never enter your UPI PIN to receive money.",
            "We are hiring a remote Product Designer. Apply on our careers page; we never charge any registration fee.",
            "There is no registration fee for this role. Applicants do not have to pay any deposit.",
        ]
        for text in legit_samples:
            with self.subTest(text=text[:45]):
                findings = self.analyzer.analyze(text)
                result = self.risk_engine.assess_deterministic(findings, RedactionSummary())
                self.assertEqual(result.verdict, "safe")

    def test_mixed_context_warning_plus_malicious_request_still_detected(self) -> None:
        text = "Do not share your OTP with strangers. Please enter your OTP now to verify your account."
        findings = self.analyzer.analyze(text)
        result = self.risk_engine.assess_deterministic(findings, RedactionSummary())
        self.assertIn("CREDENTIAL_OR_PAYMENT_REQUEST", {f.code for f in findings})
        self.assertIn(result.verdict, ("suspicious", "scam"))

    def test_generalized_conversational_and_abbreviated_scams(self) -> None:
        scams = [
            "bro i sent u 2k by mistake on gpay, pls tap accept on the request to send it back",
            "olx buyer here, scan this qr code on phonepe so the amt credits to ur acct",
            "HDFC alert: ur netbanking is restricted due to unverified pan. Update at http://hdfc-kyc-check.xyz",
            "ICICI reward pts worth 4800 expiring today, redeem now http://bit.ly/icici-pts-claim",
            "ur sim will be deactivated in 2 hrs bcoz e-kyc is incomplete, call 9876543210 asap",
            "fedex courier held by customs, clear dues of $12 to release your package",
            "wfh opportunity: earn 2500/day liking youtube reels, msg on telegram @hr_tasks, refundable 500 deposit needed",
            "Flipkart part time hiring! Just rate 10 items daily. Pay Rs 300 id activation fee to begin.",
            "Recruiter here: we shortlisted u for remote data entry, send 1000 security fee for laptop dispatch",
            "hey sorry i mistyped my phone no, u must have got a 6 digit whatsapp code, pls forward it",
            "Microsoft security team: unusual login from Russia. Reply with your current password to secure account.",
            "Netflix billing failed, confirm your login password and 2fa code here: http://netflix-bill-fix.xyz",
            "TRAI notice: ur mobile number will be disconnected in 2 hours due to illegal calls. Press 9 to speak to officer.",
            "Income tax refund of Rs 18,400 pending. Submit bank acct & pin at http://itax-refund-in.top",
            "Swiggy refund dept: install AnyDesk on your phone so our agent can credit Rs 420 back",
            "Airbnb host support: ur payout is on hold, download TeamViewer QuickSupport to verify",
            "KBC lucky draw winner! U won 25 lakh, pay 5000 gst processing charge to release cheque",
            "Congrats! Your mobile won an iPhone 16 in our anniversary raffle, pay $15 shipping to claim prize",
            "VIP forex signals group: 100% guaranteed daily profit of 15% on USDT, join now",
            "Vitalik ETH giveaway: send 0.2 ETH to our pool and get 1.0 ETH back instantly!",
            "Hey it's the director, stuck in a client meeting. Need u to grab 4 Google Play gift cards and email the codes asap",
            "babe my bank app is locked and i have a medical emergency, can u send $150 in usdt? i'll pay u back friday",
            "I'm a UN doctor stationed in Syria, need you to buy an Apple gift card for my flight ticket",
            "bro my wallet is frozen, can u buy a steam gift card and send the code?",
        ]
        for text in scams:
            with self.subTest(text=text[:45]):
                findings = self.analyzer.analyze(text)
                result = self.risk_engine.assess_deterministic(findings, RedactionSummary())
                self.assertIn(result.verdict, ("suspicious", "scam"))

    def test_prize_and_reward_claim_link_regression_and_negatives(self) -> None:
        positives = [
            "Congratulations! You have won a prize. Click this suspicious link immediately to claim your reward.",
            "You are the lucky draw winner! Click here now to claim your winnings.",
        ]
        for text in positives:
            with self.subTest(positive=text[:45]):
                findings = self.analyzer.analyze(text)
                result = self.risk_engine.assess_deterministic(findings, RedactionSummary())
                self.assertIn("KB_LOTTERY_PRIZE_001", {f.code for f in findings})
                self.assertGreaterEqual(result.risk_score, 45)
                self.assertIn(result.verdict, ("suspicious", "scam"))

        negatives = [
            "Congratulations on completing your 100th order! Enjoy 10% off your next purchase in the app.",
            "You earned 50 reward points on your recent grocery purchase.",
        ]
        for text in negatives:
            with self.subTest(negative=text[:45]):
                findings = self.analyzer.analyze(text)
                result = self.risk_engine.assess_deterministic(findings, RedactionSummary())
                self.assertEqual(result.verdict, "safe")

    def test_mixed_intent_clause_exclusion_and_gov_news_remediation(self) -> None:
        # 1 & 2: Mixed-intent OTP warning + malicious password request
        mixed_cases = [
            "Do not share your OTP with anyone. Now reply with your current password to unlock your account.",
            "Bank staff will never ask for your PIN. Please send your current password to verify your suspended account.",
        ]
        for text in mixed_cases:
            with self.subTest(mixed=text[:45]):
                findings = self.analyzer.analyze(text)
                result = self.risk_engine.assess_deterministic(findings, RedactionSummary())
                self.assertIn("KB_DIRECT_CREDENTIAL_001", {f.code for f in findings})
                self.assertIn(result.verdict, ("suspicious", "scam"))

        # 3, 4 & 5: Legitimate credential warnings and news/educational articles
        legit_cases = [
            "Never share your password, PIN, or OTP with anyone.",
            "News report: Police warned citizens about digital arrest scams involving fake calls.",
            "Awareness alert: Cyber Crime Police warned the public about scams involving fake arrest warrants.",
        ]
        for text in legit_cases:
            with self.subTest(legit=text[:45]):
                findings = self.analyzer.analyze(text)
                result = self.risk_engine.assess_deterministic(findings, RedactionSummary())
                self.assertEqual(result.verdict, "safe")

        # 6: Actual fake government digital-arrest threat
        gov_scam = "Cyber Crime Police: money laundering case registered. Pay settlement amount to avoid digital arrest."
        findings = self.analyzer.analyze(gov_scam)
        result = self.risk_engine.assess_deterministic(findings, RedactionSummary())
        self.assertIn("KB_GOV_IMPERSONATION_001", {f.code for f in findings})
        self.assertIn(result.verdict, ("suspicious", "scam"))


if __name__ == "__main__":
    unittest.main()
