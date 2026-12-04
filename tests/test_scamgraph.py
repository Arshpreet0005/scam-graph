import asyncio
import hashlib
import io
import zipfile
from pathlib import Path

import pytest

from app.casefile import bundle, legal_sections, render_case
from app.engine import Investigation
from app.extract import extract_entities, impersonated_brands, registrable_domain
from app.net import FixtureNet, _mmh3_32

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "demo_world.json"


def run(seed="https://bit.ly/sbi-kyc-24"):
    inv = Investigation(seed, FixtureNet.load(str(FIX), latency=0), mode="demo")
    asyncio.run(inv.run())
    return inv


# ---------------------------------------------------------------- extraction
def test_extracts_indian_iocs():
    html = """Pay to fraud.kyc@ybl or ramesh@okhdfcbank. Email help@scam-desk.com.
    Call +91 98765 43210 or 08765432109. <a href="https://t.me/fake_sbi_help">tg</a>
    <a href="https://wa.me/919812345678">wa</a> A/c no: 123456789012 IFSC SBIN0001234
    USDT TQ5f3XyBvK1aLmN8pR2sT4uW6xY9zA7bCd gtag('config','G-ABC1234XYZ')"""
    e = extract_entities(html)
    assert e["upi"] == {"fraud.kyc@ybl", "ramesh@okhdfcbank"}
    assert "help@scam-desk.com" in e["email"] and not any("ybl" in x for x in e["email"])
    assert {"+919876543210", "+918765432109", "+919812345678"} <= e["phone"]
    assert e["telegram"] == {"@fake_sbi_help"}
    assert "+919812345678" in e["whatsapp"]
    assert e["bank_account"] == {"123456789012"} and e["ifsc"] == {"SBIN0001234"}
    assert "G-ABC1234XYZ" in e["analytics_id"]
    assert any(c.startswith("TQ5f") for c in e["crypto"])


def test_brand_impersonation():
    assert ("sbi", "brand-token") in impersonated_brands("sbi-kyc-update.online")
    assert any(b == "paytm" for b, _ in impersonated_brands("payt-m.xyz")) or \
        any(b == "paytm" for b, _ in impersonated_brands("paytrn.xyz"))
    assert any(how == "homoglyph" for _, how in impersonated_brands("amaz0n-refund.top"))
    assert impersonated_brands("onlinesbi.sbi") == []          # the official site is not flagged
    assert impersonated_brands("myrecipes-amma.com") == []


def test_registrable_domain():
    assert registrable_domain("secure.sbi-kyc-update.online") == "sbi-kyc-update.online"
    assert registrable_domain("www.indiapost.gov.in") == "indiapost.gov.in"


def test_mmh3_matches_reference():
    mmh3 = pytest.importorskip("mmh3")
    for data in [b"", b"a", b"abc", b"hello world", bytes(range(256))]:
        assert _mmh3_32(data) == mmh3.hash(data)


# ---------------------------------------------------------------- engine
def test_operation_clustering_and_false_positive_control():
    inv = run()
    r = inv.report
    ops = set(r["operation"]["domains"])
    assert r["seed_domain"] == "sbi-kyc-update.online"
    assert {"hdfc-reward-points.top", "icici-kyc-verify.shop", "indiapost-redelivery.online",
            "pmkisan-refund-status.xyz", "panelhub.xyz"} <= ops
    # innocent blog on the same server must NOT be pulled into the operation
    assert "domain:myrecipes-amma.com" in inv.graph.nodes
    assert "myrecipes-amma.com" not in ops
    # the URL shortener is never attributed to the operator
    assert "bit.ly" not in ops
    assert r["verdict"] == "CONFIRMED SCAM" and r["score"] >= 80


def test_targets_prioritise_money():
    r = run().report
    assert r["targets"][0]["type"] == "upi"
    shared = next(t for t in r["targets"] if t["value"] == "sbi.kyc.refund@ybl")
    assert set(shared["seen_on"]) == {"sbi-kyc-update.online", "icici-kyc-verify.shop"}


def test_redirect_chain_and_exfil():
    inv = run()
    rels = {(e.relation, inv.graph.nodes[e.target].value) for e in inv.graph.edges.values()}
    assert ("redirects_to", "https://secure.sbi-kyc-update.online/verify") in rels
    assert ("exfiltrates_to", "https://api-collect.panelhub.xyz/submit.php") in rels


def test_any_operation_site_finds_the_same_operation():
    a = set(run().report["operation"]["domains"])
    b = set(run("https://pmkisan-refund-status.xyz/").report["operation"]["domains"])
    assert a == b


# ---------------------------------------------------------------- case file
def test_case_file_and_bundle_integrity():
    inv = run()
    html = asyncio.run(render_case(inv))
    assert "sbi.kyc.refund@ybl" in html and "IT Act 2000, s.66D" in html
    laws = {l["law"] for l in legal_sections(inv)}
    assert {"IT Act 2000, s.66C", "BNS 2023, s.318", "BNS 2023, s.61"} <= laws
    z = zipfile.ZipFile(io.BytesIO(asyncio.run(bundle(inv))))
    manifest = z.read("MANIFEST.sha256").decode().strip().splitlines()
    assert len(manifest) >= 20
    for line in manifest:
        digest, name = line.split("  ", 1)
        assert hashlib.sha256(z.read(name)).hexdigest() == digest
    for name in z.namelist():
        if name.startswith("evidence/"):
            assert hashlib.sha256(z.read(name)).hexdigest() == name.split("/")[1][:-4]
