"""Builds fixtures/demo_world.json — a fictional, self-consistent scam network for offline demos.

All domains, handles and numbers are invented; IPs are from the RFC 5737 documentation
range (203.0.113.0/24) so nothing here points at a real person or server.
Run: python fixtures/build_fixture.py
"""
import base64
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app.net import favicon_mmh3  # noqa: E402

FAV = bytes([0, 0, 1, 0, 1, 0, 16, 16]) + b"SBI-KIT-v3.2-panelhub" * 12
FAV_HASH = str(favicon_mmh3(FAV))
GA = "G-7KQX2M9PLD"
IP_MAIN, IP_PANEL, IP_B = "203.0.113.45", "203.0.113.77", "203.0.113.120"


def page(title, body, extra_head=""):
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{title}</title>
<link rel="icon" href="/assets/fav.ico">{extra_head}
<script async src="https://www.googletagmanager.com/gtag/js?id={GA}"></script>
<script>gtag('config','{GA}');</script></head><body>{body}</body></html>"""


SBI = page("SBI YONO – KYC Update Required", """
<h2>Dear Customer, your YONO SBI account will be BLOCKED within 24 hours</h2>
<p>आपका खाता बंद कर दिया जाएगा। तुरंत KYC update करें. Your PAN card is not linked.</p>
<form method="post" action="https://api-collect.panelhub.xyz/submit.php">
 <input name="uid" placeholder="User ID"><input type="password" name="pwd" placeholder="Net Banking Password">
 <input name="otp" placeholder="Enter OTP"><input name="dc" placeholder="Debit Card Number"><input name="cvv" placeholder="CVV">
 <button>Verify Now</button></form>
<p>Pay ₹10 verification fee via UPI: <b>sbi.kyc.refund@ybl</b></p>
<p>Help desk: <a href="https://wa.me/919876543210">WhatsApp</a> | <a href="https://t.me/sbi_kyc_helpdesk">Telegram</a></p>
""")

HDFC = page("HDFC Reward Points – Redeem Today", """
<h2>Congratulations! 7,850 HDFC reward points expire today</h2>
<p>Redeem immediately. Pay ₹49 processing charge to rewards.hdfc.redeem@ybl</p>
<p>Call us: +91 87654 32109 or WhatsApp <a href="https://wa.me/919876543210">here</a></p>
<form action="https://api-collect.panelhub.xyz/submit.php"><input name="dc" placeholder="Debit Card Number"><input name="otp" placeholder="OTP"></form>
""")

ICICI = page("ICICI iMobile – KYC Pending", """
<h2>ICICI KYC verification pending – account suspended</h2>
<p>Pay ₹10 to sbi.kyc.refund@ybl to reactivate. Support: <a href="https://t.me/sbi_kyc_helpdesk">t.me/sbi_kyc_helpdesk</a></p>
<form action="/v.php"><input name="otp" placeholder="OTP"><input type="password" name="mpin" placeholder="MPIN"></form>
""")

POST = page("India Post – Parcel on Hold", """
<h2>Your parcel is held at the warehouse due to incomplete address</h2>
<p>Pay ₹25 redelivery fee within 24 hours: indiapost.redeliver@axl</p>
<p>Customer care: 8765432109</p>
""")

PMK = page("PM-KISAN Refund Status", """
<h2>PM Kisan 17th installment refund pending</h2>
<p>Enter Aadhaar number to receive ₹6000 refund. Processing fee to pmkisan.refund@paytm</p>
<p>Helpline +91-7654321098 | Join <a href="https://t.me/pmkisan_refund_official">Telegram</a></p>
<p>USDT accepted: TQ5f3XyBvK1aLmN8pR2sT4uW6xY9zA7bCd</p>
""")

BLOG = """<!doctype html><html><head><title>Amma's Recipe Blog</title></head>
<body><h1>Gongura pachadi</h1><p>A tangy Andhra classic.</p></body></html>"""


def rdap(registrar, abuse, created, registrant="REDACTED FOR PRIVACY", email=None):
    reg_v = [["fn", {}, "text", registrant]] + ([["email", {}, "text", email]] if email else [])
    return {"events": [{"eventAction": "registration", "eventDate": created}],
            "entities": [
                {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", registrar]]],
                 "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", abuse]]]}]},
                {"roles": ["registrant"], "vcardArray": ["vcard", reg_v]}]}


R1 = ("Demo Budget Registrar Ltd", "abuse@demo-budget-registrar.example")
R2 = ("Demo Offshore Names Inc", "abuse@offshore-names.example")

world = {
    "redirects": {
        "https://bit.ly/sbi-kyc-24": "https://sbi-kyc-update.online/r?id=8812",
        "https://sbi-kyc-update.online/r?id=8812": "https://secure.sbi-kyc-update.online/verify",
    },
    "pages": {
        "https://secure.sbi-kyc-update.online/verify": {"body": SBI},
        "https://api-collect.panelhub.xyz/submit.php": {"body": '{"status":"ok","bot":"tg-forward"}'},
        "https://hdfc-reward-points.top/": {"body": HDFC},
        "https://icici-kyc-verify.shop/": {"body": ICICI},
        "https://indiapost-redelivery.online/": {"body": POST},
        "https://pmkisan-refund-status.xyz/": {"body": PMK},
        "https://myrecipes-amma.com/": {"body": BLOG},
        **{f"https://{h}/assets/fav.ico": {"b64": base64.b64encode(FAV).decode()} for h in [
            "secure.sbi-kyc-update.online", "hdfc-reward-points.top", "icici-kyc-verify.shop",
            "indiapost-redelivery.online", "pmkisan-refund-status.xyz"]},
    },
    "dns": {
        "sbi-kyc-update.online": {"A": [IP_MAIN], "NS": ["ns1.fastdns-demo.top", "ns2.fastdns-demo.top"]},
        "panelhub.xyz": {"A": [IP_PANEL], "NS": ["ns1.fastdns-demo.top"]},
        "hdfc-reward-points.top": {"A": [IP_MAIN], "NS": ["ns1.fastdns-demo.top"]},
        "icici-kyc-verify.shop": {"A": [IP_MAIN], "NS": ["ns1.fastdns-demo.top"]},
        "indiapost-redelivery.online": {"A": [IP_B], "NS": ["ns1.fastdns-demo.top"]},
        "pmkisan-refund-status.xyz": {"A": [IP_B]},
        "myrecipes-amma.com": {"A": [IP_MAIN]},
        "airtel-kyc-sim.site": {"A": [IP_B]},
        "bit.ly": {"A": ["67.199.248.10"]},
    },
    "rdap": {
        "sbi-kyc-update.online": rdap(*R1, "@days_ago:9"),
        "panelhub.xyz": rdap(*R2, "@days_ago:41", registrant="R. Kumar (fictional)", email="panelhub.admin@protonmail.example"),
        "hdfc-reward-points.top": rdap(*R1, "@days_ago:12"),
        "icici-kyc-verify.shop": rdap(*R1, "@days_ago:6"),
        "indiapost-redelivery.online": rdap(*R2, "@days_ago:22"),
        "pmkisan-refund-status.xyz": rdap(*R2, "@days_ago:3"),
        "airtel-kyc-sim.site": rdap(*R1, "@days_ago:15"),
        "myrecipes-amma.com": rdap("Demo Mainstream Registrar", "abuse@mainstream.example", "@days_ago:2400",
                                   registrant="Lakshmi R"),
    },
    "ipinfo": {
        IP_MAIN: {"status": "success", "country": "Netherlands", "city": "Amsterdam",
                  "isp": "NightOwl Bulletproof VPS (demo)", "org": "NightOwl", "as": "AS64500 NIGHTOWL-DEMO",
                  "asname": "NIGHTOWL-DEMO", "hosting": True, "abuse": "abuse@nightowl-vps.example"},
        IP_PANEL: {"status": "success", "country": "Russia", "city": "Moscow",
                   "isp": "Frantech-like Bulletproof (demo)", "org": "BPH", "as": "AS64501 BPH-DEMO",
                   "asname": "BPH-DEMO", "hosting": True, "abuse": "abuse@bph.example"},
        IP_B: {"status": "success", "country": "Singapore", "city": "Singapore",
               "isp": "Vultr-like Cloud (demo)", "org": "Cloud", "as": "AS64502 CLOUD-DEMO",
               "asname": "CLOUD-DEMO", "hosting": True, "abuse": "abuse@cloud-demo.example"},
    },
    "reverse_ip": {
        IP_MAIN: ["sbi-kyc-update.online", "secure.sbi-kyc-update.online", "hdfc-reward-points.top",
                  "icici-kyc-verify.shop", "myrecipes-amma.com"],
        IP_B: ["indiapost-redelivery.online", "pmkisan-refund-status.xyz", "airtel-kyc-sim.site"],
    },
    "ct": {
        "sbi-kyc-update.online": ["secure.sbi-kyc-update.online", "pay.sbi-kyc-update.online",
                                  "verify.sbi-kyc-update.online", "yono.sbi-kyc-update.online"],
    },
    "analytics": {GA: ["sbi-kyc-update.online", "indiapost-redelivery.online", "pmkisan-refund-status.xyz"]},
    "favicon": {FAV_HASH: ["hdfc-reward-points.top", "icici-kyc-verify.shop", "airtel-kyc-sim.site"]},
}

out = os.path.join(os.path.dirname(__file__), "demo_world.json")
with open(out, "w") as f:
    json.dump(world, f, indent=1, ensure_ascii=False)
print("wrote", out, "favicon hash", FAV_HASH)
