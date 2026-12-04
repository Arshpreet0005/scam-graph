"""Entity extraction from page content, tuned for Indian scam ecosystems."""
from __future__ import annotations

import re
from urllib.parse import urlparse

# --- UPI handles: name@psp. Restrict to known PSP suffixes to avoid matching emails.
UPI_PSPS = {
    "ybl", "ibl", "axl", "okaxis", "okhdfcbank", "okicici", "oksbi", "paytm", "ptyes",
    "ptaxis", "pthdfc", "ptsbi", "upi", "apl", "yapl", "axisbank", "icici", "sbi",
    "hdfcbank", "kotak", "fbl", "freecharge", "jio", "airtel", "waaxis", "wahdfcbank",
    "wasbi", "waicici", "naviaxis", "superyes", "timecosmos", "abfspay", "axisb",
    "idfcbank", "indus", "kbl", "pnb", "barodampay", "yesbank", "rbl", "aubank",
}
RE_UPI = re.compile(r"\b([a-zA-Z0-9.\-_]{2,64})@([a-zA-Z]{2,20})\b")
RE_EMAIL = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")
# Indian mobiles: optional +91/0, starts 6-9, 10 digits, allow separators.
RE_PHONE = re.compile(r"(?<![\d])(?:\+?91[\s\-]?|0)?([6-9]\d{4})[\s\-]?(\d{5})(?![\d])")
RE_TELEGRAM = re.compile(r"(?:https?://)?(?:t\.me|telegram\.me)/(?:joinchat/|\+)?([A-Za-z0-9_\-]{4,64})", re.I)
RE_WHATSAPP = re.compile(r"(?:https?://)?(?:wa\.me/|api\.whatsapp\.com/send\?phone=|chat\.whatsapp\.com/)\+?([A-Za-z0-9]{6,32})", re.I)
RE_BTC = re.compile(r"\b(bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
RE_ETH = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
RE_TRON = re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")
RE_IFSC = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")
RE_ACCT = re.compile(r"(?:a/?c|account)\s*(?:no\.?|number|#)?\s*[:\-]?\s*(\d{9,18})", re.I)
RE_GA = re.compile(r"\b(UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{6,12}|GTM-[A-Z0-9]{4,9})\b")
RE_FBPIXEL = re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]")
RE_HREF = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#]+)["']""", re.I)
RE_FAVICON = re.compile(r"""<link[^>]+rel=["'][^"']*icon[^"']*["'][^>]*href=["']([^"']+)["']""", re.I)

URGENCY = [
    "kyc", "blocked", "suspended", "expire", "within 24 hours", "immediately", "otp",
    "verify now", "refund", "reward", "lottery", "won", "electricity", "disconnected",
    "digital arrest", "cbi", "customs", "parcel", "fedex", "courier", "aadhaar", "pan card",
    "task", "daily income", "part time job", "investment", "guaranteed return", "double",
    "बंद", "तुरंत", "इनाम", "खाता",
]

CREDENTIAL_MARKERS = [
    'type="password"', "type='password'", "otp", "cvv", "card number", "atm pin",
    "mpin", "net banking", "user id", "aadhaar number", "debit card",
]

# Brands commonly impersonated in India. token -> canonical official domain
BRANDS = {
    "sbi": "onlinesbi.sbi", "hdfc": "hdfcbank.com", "icici": "icicibank.com",
    "axis": "axisbank.com", "kotak": "kotak.com", "pnb": "pnbindia.in",
    "paytm": "paytm.com", "phonepe": "phonepe.com", "gpay": "pay.google.com",
    "amazon": "amazon.in", "flipkart": "flipkart.com", "indiapost": "indiapost.gov.in",
    "pmkisan": "pmkisan.gov.in", "incometax": "incometax.gov.in", "epfo": "epfindia.gov.in",
    "uidai": "uidai.gov.in", "aadhaar": "uidai.gov.in", "irctc": "irctc.co.in",
    "fedex": "fedex.com", "bluedart": "bluedart.com", "airtel": "airtel.in", "jio": "jio.com",
    "bses": "bsesdelhi.com", "tneb": "tnebltd.gov.in", "npci": "npci.org.in", "rbi": "rbi.org.in",
    "cbi": "cbi.gov.in", "trai": "trai.gov.in", "customs": "cbic.gov.in",
}

SUSPICIOUS_TLDS = {"xyz", "top", "shop", "online", "site", "click", "live", "icu", "buzz",
                   "cyou", "rest", "info", "store", "vip", "work", "support", "help", "in.net"}
SHORTENERS = {"bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "t.co", "rb.gy", "shorturl.at",
              "rebrand.ly", "ow.ly", "tiny.cc", "s.id", "v.gd", "goo.su"}


def normalize_phone(m: re.Match) -> str:
    return "+91" + m.group(1) + m.group(2)


def extract_entities(html: str, base_url: str = "") -> dict[str, set[str]]:
    text = html
    out: dict[str, set[str]] = {k: set() for k in (
        "upi", "email", "phone", "telegram", "whatsapp", "crypto", "bank_account",
        "ifsc", "analytics_id", "links", "favicon")}

    for m in RE_UPI.finditer(text):
        if m.group(2).lower() in UPI_PSPS:
            out["upi"].add(f"{m.group(1)}@{m.group(2)}".lower())
    for m in RE_EMAIL.finditer(text):
        e = m.group(0).lower()
        if e.split("@", 1)[0] + "@" + e.split("@", 1)[1].split(".")[0] in out["upi"]:
            continue
        if not e.endswith((".png", ".jpg", ".svg", ".webp", ".gif")):
            out["email"].add(e)
    for m in RE_PHONE.finditer(text):
        out["phone"].add(normalize_phone(m))
    for m in RE_TELEGRAM.finditer(text):
        h = m.group(1)
        if h.lower() not in {"share", "iv", "s"}:
            out["telegram"].add("@" + h)
    for m in RE_WHATSAPP.finditer(text):
        v = m.group(1)
        if v.isdigit() and len(v) >= 10:
            out["phone"].add("+91" + v[-10:] if len(v) in (10, 12) and v[-10] in "6789" else "+" + v)
            out["whatsapp"].add("+" + v)
        else:
            out["whatsapp"].add(v)
    for rx in (RE_BTC, RE_ETH, RE_TRON):
        for m in rx.finditer(text):
            out["crypto"].add(m.group(0))
    for m in RE_ACCT.finditer(text):
        out["bank_account"].add(m.group(1))
    for m in RE_IFSC.finditer(text):
        out["ifsc"].add(m.group(1))
    for m in RE_GA.finditer(text):
        out["analytics_id"].add(m.group(1))
    for m in RE_FBPIXEL.finditer(text):
        out["analytics_id"].add("FBPX-" + m.group(1))
    for m in RE_HREF.finditer(text):
        href = m.group(1).strip()
        if href.startswith(("http://", "https://")):
            out["links"].add(href)
    for m in RE_FAVICON.finditer(text):
        out["favicon"].add(m.group(1))
    return out


def registrable_domain(host: str) -> str:
    """Cheap eTLD+1 without a PSL dependency (handles common Indian 2-level suffixes)."""
    host = host.lower().strip(".")
    parts = host.split(".")
    two_level = {"co.in", "gov.in", "org.in", "net.in", "ac.in", "nic.in", "co.uk", "com.au", "in.net"}
    if len(parts) >= 3 and ".".join(parts[-2:]) in two_level:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def host_of(url: str) -> str:
    return (urlparse(url if "://" in url else "http://" + url).hostname or "").lower()


def _lev(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def impersonated_brands(domain: str) -> list[tuple[str, str]]:
    """Return [(brand, how)] for a domain that impersonates a brand but isn't the official one."""
    d = domain.lower()
    hits = []
    label = d.rsplit(".", 1)[0] if "." in d else d
    norm = label.translate(HOMOGLYPHS).replace("rn", "m")
    tokens = re.split(r"[.\-_]", norm)
    for brand, official in BRANDS.items():
        if d == official or d.endswith("." + official):
            continue
        if any(t == brand for t in tokens) or (len(brand) >= 4 and brand in norm):
            how = "homoglyph" if brand not in label and brand in norm else "brand-token"
            hits.append((brand, how))
            continue
        if len(brand) >= 5 and any(len(t) >= 5 and _lev(t, brand) == 1 for t in tokens):
            hits.append((brand, "typosquat"))
    return hits


def urgency_hits(text: str) -> list[str]:
    low = text.lower()
    return [w for w in URGENCY if w in low]


def credential_hits(text: str) -> list[str]:
    low = text.lower()
    return [w for w in CREDENTIAL_MARKERS if w in low]
