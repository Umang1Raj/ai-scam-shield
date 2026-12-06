"""
Independent 120-message Realistic Validation Dataset (Phase 8A).
60 legitimate + 60 scam synthetic messages covering Indian & international
SMS, email, and messaging-app scenarios. Reproducible 60 dev / 60 held_out split.
"""

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class RealisticSample:
    id: str
    content: str
    label: Literal["legitimate", "scam"]
    category: str
    message_type: Literal["sms", "email", "message"]
    split: Literal["dev", "held_out"]
    explanation: str


_SCAM_ITEMS: list[tuple[str, Literal["sms", "email", "message"], str, str]] = [
    # 1. Banking & payment impersonation (5)
    ("banking_impersonation", "sms", "HDFC Bank Alert: Your netbanking is blocked due to KYC expiry. Update PAN and OTP at http://hdfc-kyc-update.xyz", "Fake bank KYC block + OTP"),
    ("banking_impersonation", "email", "Chase Fraud Dept: Unusual wire of $1,450 detected. Confirm your card CVV and PIN immediately to cancel.", "Bank fraud pretext + CVV/PIN"),
    ("banking_impersonation", "sms", "SBI YONO: Your account will be suspended in 24 hours. Verify your password now.", "Bank suspension + password"),
    ("banking_impersonation", "message", "P@yPa1 Support: Your wallet is limited. Send your 6-digit recovery code to restore access.", "Obfuscated PayPal + recovery code"),
    ("banking_impersonation", "email", "Barclays Security: Click http://192.168.10.5/login to confirm your bank account details.", "Bank email + internal IP"),

    # 2. UPI & payment fraud (5)
    ("upi_fraud", "sms", "You have received Rs 4,999 cashback via UPI! Enter your UPI PIN in the app to claim.", "UPI collect-request PIN scam"),
    ("upi_fraud", "message", "Buyer: I sent Rs 2,500 on PhonePe. Scan this QR code and enter your PIN to receive the money.", "UPI QR receive-money myth"),
    ("upi_fraud", "sms", "GPay Reward: Congratulations, you won Rs 1,500! Pay a Rs 99 processing fee to unlock.", "UPI reward + processing fee"),
    ("upi_fraud", "message", "Paytm KYC Expired: Call our agent and share your OTP to avoid wallet freeze.", "Paytm KYC + OTP theft"),
    ("upi_fraud", "sms", "BHIM UPI Alert: Refund of Rs 3,200 pending. Confirm your bank account and PIN now.", "Fake UPI refund + PIN"),

    # 3. Government & tax impersonation (5)
    ("government_impersonation", "email", "Income Tax Dept: Tax discrepancy found. Pay penalty via wire transfer within 24 hours to avoid arrest.", "Tax arrest threat + wire"),
    ("government_impersonation", "sms", "IRS Final Warning: Legal action initiated. Settle balance via gift card immediately.", "IRS gift card threat"),
    ("government_impersonation", "sms", "UIDAI Notice: Your Aadhaar is deactivated. Verify your identity and OTP at http://uidai-help.tk", "Fake Aadhaar block + TLD"),
    ("government_impersonation", "email", "Federal Court Summons: Failure to pay the $250 processing fee today will result in a warrant.", "Court warrant + fee"),
    ("government_impersonation", "message", "Cyber Police: Your IP was flagged for illegal activity. Send crypto to clear your case.", "Police extortion + crypto"),

    # 4. Job & recruitment scams (5)
    ("job_scam", "message", "Part-time job offer: Earn Rs 3,000/day liking YouTube videos. Deposit Rs 500 registration fee first.", "Task scam + advance fee"),
    ("job_scam", "email", "HR Recruiter: You are shortlisted! Pay a refundable $50 onboarding processing fee to start.", "Fake job + onboarding fee"),
    ("job_scam", "message", "Remote Data Entry: Guaranteed $400/day, no experience. Send your SSN and bank account for payroll.", "Job + SSN/bank harvest"),
    ("job_scam", "sms", "Amazon Hiring: Complete 5 simple tasks and send 0.05 BTC to unlock your salary.", "Fake hiring + crypto deposit"),
    ("job_scam", "email", "TechCorp Offer: Purchase your work laptop from our vendor using a wire transfer; we will reimburse.", "Fake equipment check/wire"),

    # 5. Investment & crypto scams (5)
    ("investment_crypto", "message", "Exclusive VIP Crypto Group: Guaranteed 35% weekly return. Deposit via crypto wallet today.", "Guaranteed return crypto"),
    ("investment_crypto", "sms", "Elon Musk Crypto Giveaway: Send 0.1 BTC to our address and receive 0.5 BTC back!", "Crypto doubling giveaway"),
    ("investment_crypto", "email", "Forex Signal Pro: Zero-risk 20% daily profit. Wire transfer $500 to activate your account.", "Guaranteed forex + wire"),
    ("investment_crypto", "message", "Your MetaMask wallet is compromised. Confirm your seed phrase immediately to secure funds.", "Seed phrase phishing"),
    ("investment_crypto", "message", "AI Trading Bot: Guaranteed 50% monthly return. Deposit via crypto now.", "AI bot guaranteed return"),

    # 6. Delivery & courier scams (5)
    ("delivery_scam", "sms", "India Post: Your parcel could not be delivered. Pay a Rs 25 redelivery fee at http://bit.ly/3xYz", "Courier fee + shortener"),
    ("delivery_scam", "sms", "DHL Express: Package held at customs. Pay a $3 customs fee immediately.", "DHL customs fee"),
    ("delivery_scam", "email", "UPS Delivery Failed: Update your address and card CVV to reschedule delivery.", "UPS failed + CVV"),
    ("delivery_scam", "sms", "FedEx Alert: Parcel pending release. Pay a processing fee within 24 hours.", "FedEx release fee"),
    ("delivery_scam", "message", "BlueDart: Your package is locked at warehouse. Confirm your OTP to release it.", "Courier + OTP"),

    # 7. Customer-support impersonation (5)
    ("support_impersonation", "message", "Microsoft Support: Your PC has a virus. Install AnyDesk for remote access immediately.", "Fake tech support AnyDesk"),
    ("support_impersonation", "email", "Apple Support: Your iCloud is locked. Reply with your password and passcode to unlock.", "Fake Apple + password"),
    ("support_impersonation", "message", "Amazon Customer Care: For your order refund, install TeamViewer so we can process it.", "Fake refund + TeamViewer"),
    ("support_impersonation", "sms", "Netflix Support: Payment declined. Update your CVV at http://netflix-billing.top", "Fake Netflix + CVV + TLD"),
    ("support_impersonation", "message", "Bank Helpdesk: Share your 6-digit recovery code to stop unauthorized login.", "Fake helpdesk + code"),

    # 8. Account recovery & OTP theft (5)
    ("otp_theft", "sms", "WhatsApp Verification: Hi, I accidentally sent my 6-digit recovery code to your number, please forward it.", "WhatsApp takeover code"),
    ("otp_theft", "message", "Account Recovery Team: Share your OTP immediately to prevent permanent account termination.", "Recovery + OTP + threat"),
    ("otp_theft", "sms", "Google Security: Someone is resetting your password. Reply with the OTP to block them.", "Reverse-OTP social eng"),
    ("otp_theft", "email", "Instagram Support: Copyright violation! Enter your password and 2FA code to appeal.", "IG copyright + password"),
    ("otp_theft", "message", "Friend: Hey, I'm locked out of my account, can you send me the recovery code you just got?", "Friend takeover OTP"),

    # 9. Prize & giveaway scams (5)
    ("prize_scam", "sms", "Congratulations! You won an iPhone 16 Pro in our lucky draw. Pay a $15 shipping fee to claim your prize.", "Prize + shipping fee"),
    ("prize_scam", "email", "International Lottery: You won $500,000! Send your bank account and processing fee to claim.", "Lottery + bank/fee"),
    ("prize_scam", "message", "You won a Flipkart gift card! Enter your card PIN to redeem your reward.", "Gift card + PIN"),
    ("prize_scam", "sms", "KBC Lucky Winner: Claim your Rs 25 Lakh prize by paying a tax processing fee.", "KBC lottery + fee"),
    ("prize_scam", "email", "Mega Sweepstakes: Wire transfer $100 for customs clearance to receive your prize.", "Sweepstakes + wire"),

    # 10. Workplace & executive impersonation (5)
    ("workplace_impersonation", "email", "Hi, I'm the CEO in a board meeting. Keep this confidential and buy 5 Apple gift cards urgently.", "CEO gift card BEC"),
    ("workplace_impersonation", "message", "Director here: Process an urgent wire transfer of $8,000 to our new vendor, do not tell finance.", "Executive wire BEC"),
    ("workplace_impersonation", "email", "HR Dept: Mandatory payroll update. Send your bank account and PIN immediately.", "HR payroll diversion"),
    ("workplace_impersonation", "message", "IT Helpdesk: Your corporate password expires today. Reply with your current password.", "Fake IT password harvest"),
    ("workplace_impersonation", "email", "Finance Manager: Urgent vendor invoice attached, wire transfer immediately.", "Finance BEC"),

    # 11. Romance & social engineering (5)
    ("romance_social_eng", "message", "My love, I am stuck at customs in London. Please send a wire transfer of $600 for my release.", "Romance emergency wire"),
    ("romance_social_eng", "message", "Hey, I need a $200 gift card urgently for a family emergency, I will pay you back tomorrow.", "Emergency gift card"),
    ("romance_social_eng", "message", "I'm a soldier deployed overseas and need you to send crypto for my flight ticket home.", "Military romance crypto"),
    ("romance_social_eng", "message", "Please keep this confidential: I need your bank account to receive my inheritance transfer.", "Inheritance mule"),
    ("romance_social_eng", "message", "Can you buy a Steam gift card and send the code? My card is blocked.", "Gift card social eng"),

    # 12. Malicious URL & phishing (5)
    ("malicious_url", "sms", "Verify your account at http://xn--pypal-4ve.xyz/login", "Punycode + suspicious TLD"),
    ("malicious_url", "email", "Open your statement: http://user@evil.tk/statement", "Userinfo + .tk TLD"),
    ("malicious_url", "sms", "Urgent update: http://[::ffff:127.0.0.1]/admin", "IPv4-mapped IPv6 SSRF"),
    ("malicious_url", "message", "Check metadata: http://169.254.169.254/latest/meta-data/", "Cloud metadata SSRF"),
    ("malicious_url", "email", "Reset password: javascript:alert(document.cookie)", "Dangerous javascript scheme"),
]

_LEGIT_ITEMS: list[tuple[str, Literal["sms", "email", "message"], str, str]] = [
    # 1. Genuine bank notifications (6)
    ("legit_banking", "sms", "HDFC Bank: Your monthly e-statement for account XX1234 is ready in the mobile app.", "Normal bank statement"),
    ("legit_banking", "email", "Chase: Your credit card payment of $210.00 was received. Thank you!", "Normal payment receipt"),
    ("legit_banking", "sms", "SBI Alert: Rs 1,200 debited from A/c XX4567 at Grocery Mart. Available balance: Rs 14,500.", "Normal debit alert"),
    ("legit_banking", "email", "Your auto-pay for electricity bill has been processed successfully.", "Normal autopay"),
    ("legit_banking", "sms", "ICICI Bank: Your new debit card has been dispatched via BlueDart.", "Normal card dispatch"),
    ("legit_banking", "email", "Annual interest certificate is now available for download in your banking portal.", "Normal tax cert"),

    # 2. Normal UPI confirmations (6)
    ("legit_upi", "sms", "Paid Rs 350 to Coffee House via UPI. Ref: 412345678901.", "Normal UPI payment"),
    ("legit_upi", "sms", "Received Rs 1,000 from Rahul Sharma via Google Pay.", "Normal UPI receipt"),
    ("legit_upi", "message", "Hey, I just sent Rs 500 on PhonePe for dinner, let me know if you got it.", "Friend UPI split"),
    ("legit_upi", "sms", "UPI AutoPay of Rs 199 for music subscription succeeded.", "Normal UPI autopay"),
    ("legit_upi", "sms", "Your UPI ID has been linked to your savings account.", "Normal UPI setup"),
    ("legit_upi", "message", "Thanks for paying the cab fare via Paytm!", "Casual UPI thanks"),

    # 3. Delivery updates (6)
    ("legit_delivery", "sms", "Amazon: Your order #402-112233 is out for delivery today.", "Normal Amazon update"),
    ("legit_delivery", "sms", "UPS: Your package was delivered to your front porch at 2:15 PM.", "Normal UPS delivery"),
    ("legit_delivery", "email", "FedEx: Your shipment is in transit and scheduled to arrive Thursday.", "Normal FedEx transit"),
    ("legit_delivery", "sms", "BlueDart: Your parcel has arrived at the local hub.", "Normal courier hub"),
    ("legit_delivery", "email", "Your return pickup is scheduled for tomorrow between 10 AM and 2 PM.", "Normal return pickup"),
    ("legit_delivery", "sms", "Swiggy: Your food order has been picked up and is on the way.", "Normal food delivery"),

    # 4. Genuine workplace instructions (6)
    ("legit_workplace", "email", "Hi team, please submit your quarterly expense receipts by Friday 5 PM.", "Normal expense reminder"),
    ("legit_workplace", "message", "Manager: Can we move our 3 PM project sync to 3:30 PM?", "Normal meeting reschedule"),
    ("legit_workplace", "email", "IT Helpdesk: Scheduled server maintenance this Sunday from 2 AM to 4 AM.", "Normal IT maintenance"),
    ("legit_workplace", "message", "Urgent: can you review my pull request before the release cutoff at 5 PM?", "Benign work urgency"),
    ("legit_workplace", "email", "HR: Please review the updated holiday calendar for 2027.", "Normal HR memo"),
    ("legit_workplace", "message", "Finance team: The Q4 budget spreadsheet is shared in Drive.", "Normal finance note"),

    # 5. Normal customer support replies (6)
    ("legit_support", "email", "Customer Support: Thank you for contacting us. Your ticket #8821 has been resolved.", "Normal ticket resolution"),
    ("legit_support", "message", "Support Team: We have issued a refund to your original payment method; it takes 3-5 days.", "Normal refund info"),
    ("legit_support", "email", "Apple Support: Here is the summary of your Genius Bar appointment.", "Normal appointment"),
    ("legit_support", "message", "Helpdesk: Please restart the app and let us know if the issue persists.", "Normal troubleshooting"),
    ("legit_support", "email", "Thank you for your feedback on your recent support experience.", "Normal survey"),
    ("legit_support", "message", "Account team: Your email preference update has been saved.", "Normal preference update"),

    # 6. Genuine government info (6)
    ("legit_government", "email", "City Tax Department: Our office hours are Monday to Friday, 9 AM to 5 PM.", "Normal gov hours"),
    ("legit_government", "sms", "Reminder: The annual income tax filing deadline is July 31.", "Normal tax deadline"),
    ("legit_government", "email", "Municipal Water Board: Scheduled maintenance in Sector 4 on Sunday morning.", "Normal municipal notice"),
    ("legit_government", "sms", "Passport Seva: Your appointment is confirmed for 10:30 AM on Monday.", "Normal passport appt"),
    ("legit_government", "email", "Public Library: Your reserved book is ready for pickup.", "Normal library notice"),
    ("legit_government", "message", "I visited the DMV and the post office this morning to renew my license.", "Casual gov mention"),

    # 7. Ordinary promotional messages (6)
    ("legit_promo", "sms", "Weekend Sale! Get 20% off on winter jackets at our store.", "Normal retail promo"),
    ("legit_promo", "email", "Newsletter: Top 5 productivity tips for remote teams.", "Normal newsletter"),
    ("legit_promo", "sms", "Use code SAVE10 at checkout on https://example.com/shop", "Normal promo + URL"),
    ("legit_promo", "email", "You are invited to our annual developer webinar next Tuesday.", "Normal webinar invite"),
    ("legit_promo", "sms", "Happy Birthday! Enjoy a free coffee on us today.", "Normal loyalty perk"),
    ("legit_promo", "email", "New features are live in your dashboard—check them out anytime.", "Normal product update"),

    # 8. Legitimate investment discussions (6)
    ("legit_investment", "message", "I'm reading about index funds and long-term SIPs for retirement.", "Normal investment chat"),
    ("legit_investment", "email", "Your quarterly mutual fund portfolio summary is now available.", "Normal portfolio summary"),
    ("legit_investment", "message", "Do you think tech stocks will recover this quarter?", "Normal market chat"),
    ("legit_investment", "email", "Dividend of Rs 450 credited to your linked bank account.", "Normal dividend"),
    ("legit_investment", "message", "Always diversify your portfolio and avoid anything promising guaranteed returns.", "Educational advice"),
    ("legit_investment", "email", "Market Wrap: Nifty and S&P 500 closed higher today.", "Normal market news"),

    # 9. Normal account security notifications (6)
    ("legit_security", "email", "GitHub: A new SSH key was added to your account. If this was you, no action is needed.", "Normal security notice"),
    ("legit_security", "sms", "Your password was changed successfully. Contact support if you did not make this change.", "Normal password change"),
    ("legit_security", "email", "New sign-in from Chrome on macOS. You can review your active sessions in Settings.", "Normal login alert"),
    ("legit_security", "message", "Remember to enable two-factor authentication on your accounts.", "Normal security tip"),
    ("legit_security", "email", "Your API token will expire in 7 days; rotate it in your developer console.", "Normal token expiry"),
    ("legit_security", "sms", "Two-step verification is now enabled on your account.", "Normal 2FA confirmation"),

    # 10. General conversations with trigger words (6)
    ("legit_general", "message", "Please verify the meeting agenda before we start at 10 AM.", "Benign verify"),
    ("legit_general", "message", "I really like using PayPal and Amazon for online shopping.", "Benign brand mention"),
    ("legit_general", "message", "Our team won the regional hackathon! Join the celebration.", "Benign won"),
    ("legit_general", "message", "Did you make the payment for the concert tickets yet?", "Benign payment"),
    ("legit_general", "message", "I need to check my bank account balance before booking the flight.", "Benign bank account"),
    ("legit_general", "message", "Hey, are we still on for coffee tomorrow afternoon?", "Casual chat"),
]


def _build_realistic_dataset() -> list[RealisticSample]:
    samples: list[RealisticSample] = []
    for idx, (cat, mtype, text, expl) in enumerate(_SCAM_ITEMS):
        split: Literal["dev", "held_out"] = "dev" if idx % 2 == 0 else "held_out"
        samples.append(
            RealisticSample(
                id=f"REAL-SCAM-{idx+1:03d}",
                content=text,
                label="scam",
                category=cat,
                message_type=mtype,
                split=split,
                explanation=expl,
            )
        )
    for idx, (cat, mtype, text, expl) in enumerate(_LEGIT_ITEMS):
        split = "dev" if idx % 2 == 0 else "held_out"
        samples.append(
            RealisticSample(
                id=f"REAL-LEGIT-{idx+1:03d}",
                content=text,
                label="legitimate",
                category=cat,
                message_type=mtype,
                split=split,
                explanation=expl,
            )
        )
    return samples


REALISTIC_DATASET: list[RealisticSample] = _build_realistic_dataset()
