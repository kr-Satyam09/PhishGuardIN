from pathlib import Path
import pandas as pd

OUTPUT_PATH = Path("data/datasets/processed/scam_dataset.csv")

SEED_SAMPLES = [
    # Utility threats
    ("Dear consumer your electricity power will be disconnect tonight at 9.30 pm because previous month bill not update. Call officer [REDACTED_PHONE] immediately.", "utility_threat"),
    ("Aapki bijli aaj raat 9 baje kat jayegi. Pichle mahine ka bill update nahi hua hai. Turant bijli officer [REDACTED_PHONE] par sampark karein.", "utility_threat"),
    ("Urgent notice: IGL gas connection will be disconnected today 8pm due to pending bill. Call helpline [REDACTED_PHONE].", "utility_threat"),
    ("Final warning electricity meter disconnect tonight. Update bill immediately call [REDACTED_PHONE]", "utility_threat"),
    # Bank KYC phishing
    ("Dear SBI user your YONO account has been suspended. Complete KYC immediately at https://sbi-kyc-update.xyz or account will be blocked.", "bank_kyc"),
    ("Aapka HDFC bank khata band hone wala hai. Turant PAN update karne ke liye is link par click karein bit.ly/3xFakeKyc", "bank_kyc"),
    ("ICICI Bank Alert: Your netbanking will expire today. Download official kyc app http://icici-verify.top/kyc.apk", "bank_kyc"),
    ("Dear customer update KYC within 24 hours to avoid account block http://axis-pan-verify.click", "bank_kyc"),
    # Digital arrest
    ("This is Mumbai Crime Branch. An FIR is registered against your Aadhaar for money laundering. Stay on Skype verification for digital arrest.", "digital_arrest"),
    ("CBI notice: Illegal parcel seized in your name by customs and narcotics department. Join video call immediately or arrest warrant will be issued.", "digital_arrest"),
    ("Enforcement Directorate alert: Your bank account is linked to fraud. Transfer funds to RBI safe verification account immediately.", "digital_arrest"),
    ("Police verification required urgently. Digital arrest warrant issued in your name, do not tell family.", "digital_arrest"),
    # Parcel / customs
    ("India Post: Your package held due to incomplete address. Pay Rs 25 redelivery fee at http://indiapost-track.xyz", "parcel_customs"),
    ("FedEx alert: Your parcel detained at Mumbai customs containing illegal items. Call customs officer [REDACTED_PHONE] urgently.", "parcel_customs"),
    ("DHL delivery failed twice. Update address immediately within 2 hours http://dhl-india-fee.top", "parcel_customs"),
    ("Customs clearance pending for your international parcel. Click link to release package.", "parcel_customs"),
    # UPI / lottery
    ("Congratulations! You won lottery Rs 25 lakh in KBC lucky draw. Send Rs 5000 processing fee or accept UPI request.", "upi_lottery"),
    ("Aapne PhonePe cashback Rs 4999 jeet liya hai! Paise receive karne ke liye apna UPI PIN enter karein.", "upi_lottery"),
    ("KBC winner announcement! Call WhatsApp officer [REDACTED_PHONE] to claim your prize money today.", "upi_lottery"),
    ("Scratch card won Rs 2000 cashback. Click pay and enter UPI PIN to receive money in account.", "upi_lottery"),
    # Relative emergency
    ("Hi dad I lost my phone, this is my new number. Urgent hospital emergency, please send Rs 15000 immediately to [REDACTED_UPI].", "relative_emergency"),
    ("Papa mera accident ho gaya hai hospital mein hoon, naye number se message kar raha hoon, turant paise bhej do.", "relative_emergency"),
    ("Uncle I am stuck at airport lost wallet, send money urgently on this UPI ID I will return tonight.", "relative_emergency"),
    ("Mummy phone toot gaya hai dost ke phone se bol raha hoon urgent paise chahiye is number par bhej do.", "relative_emergency"),
    # Legitimate / safe notifications
    ("HDFC Bank: Rs 1,250.00 debited from A/c XX4321 on 24-11-26 via UPI. Avl Bal Rs 24,500.00. Not you? Call official number on card.", "safe"),
    ("Your OTP for SBI netbanking login is 482910. Valid for 5 minutes. Do not share this OTP with anyone.", "safe"),
    ("BESCOM: Thank you! Your electricity bill payment of Rs 1,840 has been received successfully. Receipt No 998123.", "safe"),
    ("IRCTC: Ticket confirmed for Train 12018 Dehradun Shatabdi on 28-Nov. Coach C4 Seat 22.", "safe"),
    ("Airtel: Your prepaid pack of Rs 299 has been recharged successfully. Enjoy unlimited calls and 1.5GB/day.", "safe"),
    ("Namaste beta, kal subah 10 baje mandir chalenge. Ghar pahunch kar phone karna.", "safe"),
    ("Amazon: Your order for Philips LED Bulb is out for delivery today. Share OTP 5521 with delivery agent at doorstep.", "safe"),
    ("ICICI Bank: Statement for Credit Card ending 8821 for Nov 2026 is generated. Total due Rs 3,420 due by 12-Dec.", "safe"),
]


def main() -> None:
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    df = pd.DataFrame(SEED_SAMPLES, columns=["text", "label"])
    df.to_csv(OUTPUT_PATH, index=False)
    print(f"Saved {len(df)} seed rows to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
