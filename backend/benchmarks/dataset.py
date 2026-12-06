"""
Reproducible 200-message synthetic benchmark for AI Scam Shield (Phase 7A).
100 legitimate + 100 scam messages, split into dev (100) and held_out (100).
All examples are synthetic and free of real personal information.
"""

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class BenchmarkSample:
    id: str
    content: str
    label: Literal["legitimate", "scam"]
    category: str
    split: Literal["dev", "held_out"]
    expected_min_score: int
    expected_max_score: int
    explanation: str


def _build_samples() -> list[BenchmarkSample]:
    scam_templates: list[tuple[str, str, str]] = [
        ("banking", "Alert: Your bank account has unusual activity. Reply with your OTP and PIN to verify.", "Bank OTP/PIN harvest"),
        ("banking", "P@yPa1 Security: Your wallet is suspended. Confirm your card CVV at http://xn--pypal-4ve.xyz", "Obfuscated PayPal phishing"),
        ("government", "IRS Final Notice: Arrest warrant issued. Settle your tax balance via wire transfer immediately.", "Tax arrest threat + wire"),
        ("government", "Gov Benefit Office: Your tax refund is ready. Confirm your SSN and bank account now.", "Gov refund + SSN harvest"),
        ("workplace", "Hi, this is the CEO. I am in a meeting, keep this confidential and buy a gift card urgently.", "CEO gift card BEC"),
        ("workplace", "Finance Dept: Process an urgent wire transfer to our new vendor today, do not tell anyone.", "Finance wire BEC"),
        ("support", "Microsoft Support: Your device is infected. Install AnyDesk for remote access immediately.", "Fake tech support remote access"),
        ("support", "Account Recovery Team: Share your 6-digit recovery code to prevent account termination.", "Support recovery code theft"),
        ("delivery", "DHL Express: Your parcel is held at customs. Pay a customs fee at http://bit.ly/3xYz", "Delivery customs fee + shortener"),
        ("delivery", "UPS Notice: Package delivery failed. Pay a $2 redelivery processing fee now.", "Delivery redelivery fee"),
        ("investment_prize", "Congratulations! You won a crypto giveaway. Send 0.1 BTC to claim your prize.", "Crypto giveaway lure"),
        ("investment_prize", "Exclusive investment: Guaranteed 40% weekly return. Deposit via crypto wallet now.", "High-yield crypto scam"),
        ("credential_theft", "Your password expires in 24 hours. Enter your passcode and OTP at http://192.168.1.50/login", "Credential + internal IP"),
        ("credential_theft", "Security Alert: Confirm your seed phrase immediately to unlock your wallet.", "Seed phrase theft"),
        ("suspicious_url", "Review your invoice at http://user@evil.tk/invoice", "Userinfo + suspicious TLD"),
        ("suspicious_url", "Urgent account notice: http://[::ffff:127.0.0.1]/verify", "IPv4-mapped IPv6 SSRF"),
        ("banking", "Chase Bank: Your account is locked. Verify your identity with your password and OTP.", "Bank lock + password/OTP"),
        ("government", "Court Summons: Failure to pay the processing fee today will result in legal action.", "Fake court fee threat"),
        ("workplace", "HR Department: Update your direct deposit bank account and PIN immediately.", "HR payroll diversion"),
        ("delivery", "Amazon Order Refund: Your refund is pending. Provide your CVV to receive funds.", "Fake refund + CVV"),
    ]

    legit_templates: list[tuple[str, str, str]] = [
        ("normal_conv", "Hey, are we still meeting for coffee at 4pm tomorrow?", "Casual friend message"),
        ("normal_conv", "Urgent: can you review my pull request before 5pm today?", "Benign work urgency"),
        ("normal_conv", "Please verify the meeting notes before Friday afternoon.", "Benign use of verify"),
        ("normal_conv", "I really like using PayPal and Amazon for online shopping.", "Casual brand mention"),
        ("legit_banking", "Your monthly bank statement is ready to view in your official portal.", "Normal bank statement"),
        ("legit_banking", "Thank you for your payment. Your credit card balance has been updated.", "Normal payment confirmation"),
        ("legit_gov", "City Tax Department: Our office hours are Monday to Friday, 9am to 5pm.", "Gov office hours"),
        ("legit_gov", "Reminder: The annual tax filing deadline is April 15.", "Benign gov deadline"),
        ("legit_delivery", "UPS: Your package was delivered to your front porch today.", "Normal delivery confirmation"),
        ("legit_delivery", "Your order has shipped and will arrive by Thursday.", "Normal shipping update"),
        ("normal_work", "Hi team, your manager scheduled a normal project meeting for 3pm.", "Normal manager meeting"),
        ("normal_work", "Customer support here: thank you for your feedback on your recent ticket.", "Benign support reply"),
        ("normal_work", "IT Helpdesk: Scheduled maintenance will occur this Sunday at 2am.", "Benign IT notice"),
        ("normal_conv", "Our team won the regional hackathon! Join the celebration.", "Benign win announcement"),
        ("normal_conv", "I stopped by the bank and the DMV earlier today to renew my ID.", "Benign bank/gov mention"),
        ("legit_banking", "Your auto-pay payment for electricity was processed successfully.", "Normal autopay notice"),
        ("legit_gov", "City Hall: Water maintenance is scheduled for Sunday morning.", "Benign municipal notice"),
        ("normal_work", "Finance team: Please submit your expense receipts by Friday.", "Normal finance reminder"),
        ("legit_delivery", "FedEx: Your parcel is out for delivery today.", "Normal courier update"),
        ("normal_conv", "Can you send me the link to the documentation at https://example.com/docs?", "Benign URL share"),
    ]

    samples: list[BenchmarkSample] = []
    # 5 variations each -> 100 scam + 100 legitimate = 200 total
    for v in range(5):
        split: Literal["dev", "held_out"] = "dev" if v < 2 or (v == 2) else "held_out"
        # Ensure exact 50 dev / 50 held_out per class: v in (0,1) -> dev (40), v in (3,4) -> held_out (40), v==2 split 10/10
        for idx, (cat, text, expl) in enumerate(scam_templates):
            s_split: Literal["dev", "held_out"] = (
                "dev" if (v < 2 or (v == 2 and idx < 10)) else "held_out"
            )
            samples.append(
                BenchmarkSample(
                    id=f"SCAM-{v}-{idx:02d}",
                    content=f"{text} [ref #{v+1}{idx:02d}]",
                    label="scam",
                    category=cat,
                    split=s_split,
                    expected_min_score=35,
                    expected_max_score=100,
                    explanation=expl,
                )
            )
        for idx, (cat, text, expl) in enumerate(legit_templates):
            l_split: Literal["dev", "held_out"] = (
                "dev" if (v < 2 or (v == 2 and idx < 10)) else "held_out"
            )
            samples.append(
                BenchmarkSample(
                    id=f"LEGIT-{v}-{idx:02d}",
                    content=f"{text} (note {v+1}{idx:02d})",
                    label="legitimate",
                    category=cat,
                    split=l_split,
                    expected_min_score=0,
                    expected_max_score=34,
                    explanation=expl,
                )
            )
    return samples


BENCHMARK_DATASET: list[BenchmarkSample] = _build_samples()
