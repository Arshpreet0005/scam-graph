"""Police-ready case file: narrative, legal mapping, actions, and a hashed evidence bundle."""
from __future__ import annotations

import hashlib
import io
import json
import os
import zipfile
from datetime import datetime, timezone

import httpx
from jinja2 import Environment, FileSystemLoader, select_autoescape

from .engine import Investigation

TEMPLATES = os.path.join(os.path.dirname(__file__), "templates")
env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html"]))
env.filters["utc"] = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%d %b %Y %H:%M:%S UTC")


def legal_sections(inv: Investigation) -> list[dict]:
    """Indicative mapping of findings to Indian law. Must be confirmed by the IO / legal counsel."""
    g, r = inv.graph, inv.report or {}
    codes = {s["code"] for n in g.nodes.values() for s in n.signals}
    has_pay = any(g.by_type(t) for t in ("upi", "bank_account", "crypto"))
    out = []
    if "CREDENTIAL_HARVEST" in codes:
        out.append({"law": "IT Act 2000, s.66C", "title": "Identity theft",
                    "basis": "Pages collect passwords / OTP / card details of victims"})
    if "BRAND_IMPERSONATION" in codes:
        out.append({"law": "IT Act 2000, s.66D", "title": "Cheating by personation using a computer resource",
                    "basis": f"Sites impersonate {', '.join(b.upper() for b in r.get('impersonated_brands', []))}"})
        out.append({"law": "BNS 2023, s.319", "title": "Cheating by personation",
                    "basis": "Victims deceived into believing they deal with a bank / government body"})
        out.append({"law": "BNS 2023, s.336 & s.340", "title": "Forgery of electronic records; using them as genuine",
                    "basis": "Counterfeit login / KYC pages presented as genuine"})
    if has_pay:
        out.append({"law": "BNS 2023, s.318", "title": "Cheating",
                    "basis": "Victims induced to pay into UPI / bank / crypto accounts listed in this file"})
    if len(r.get("operation", {}).get("domains", [])) > 1:
        out.append({"law": "BNS 2023, s.61", "title": "Criminal conspiracy",
                    "basis": f"{len(r['operation']['domains'])} sites share operator infrastructure"})
        out.append({"law": "BNS 2023, s.111", "title": "Organised crime (includes cyber-crime by a syndicate)",
                    "basis": "Continuing multi-site campaign with shared payment and contact channels"})
    return out


def action_plan(inv: Investigation) -> list[dict]:
    r = inv.report or {}
    t = r.get("targets", [])
    by = lambda k: [x for x in t if x["type"] == k]
    steps = []
    money = by("upi") + by("bank_account")
    if money:
        steps.append({"priority": "P0 — within hours", "who": "NPCI / PSP banks via NCRP & CFCFRMS",
                      "what": f"Freeze & trace {len(money)} payment IDs; request KYC, linked accounts, IP & device logs",
                      "how": "Notice under BNSS 2023 s.94 (production of documents) and s.106 (seizure / freezing)",
                      "ids": [x["value"] for x in money]})
    if by("crypto"):
        steps.append({"priority": "P0", "who": "Exchanges / FIU-IND", "what": "Flag & trace wallets",
                      "how": "Exchange compliance request; on-chain tracing", "ids": [x["value"] for x in by("crypto")]})
    phones = sorted({x["value"] for x in by("phone") + by("whatsapp")})
    if phones:
        steps.append({"priority": "P1 — same day", "who": "DoT (Sanchar Saathi / Chakshu), TSPs, Meta LE portal",
                      "what": "Block numbers & IMEIs; obtain CAF/KYC, CDRs, tower data; WhatsApp account data",
                      "how": "BNSS s.94 notice to TSP; Chakshu report", "ids": phones})
    if by("telegram"):
        steps.append({"priority": "P1", "who": "Telegram abuse / legal", "what": "Takedown & subscriber data",
                      "how": "IT Act s.79(3)(b) notice", "ids": [x["value"] for x in by("telegram")]})
    doms = by("domain")
    if doms:
        steps.append({"priority": "P1", "who": "Registrars, hosting providers, CERT-In, MeitY",
                      "what": f"Suspend {len(doms)} domains; preserve server logs; blocking under IT Act s.69A",
                      "how": "Abuse reports + IT Act s.79(3)(b) notice; preservation request",
                      "ids": [f"{x['value']} ({x.get('registrar') or 'registrar n/a'}; abuse: {x.get('abuse') or 'n/a'})" for x in doms]})
    ips = by("ip")
    if ips:
        steps.append({"priority": "P2", "who": "Hosting providers / MLAT if offshore",
                      "what": "Server imaging, access logs, payment records of hosting account",
                      "how": "Abuse desk + preservation; MLAT / Letter Rogatory for foreign hosts",
                      "ids": [f"{x['value']} — {x.get('isp')}, {x.get('country')}" for x in ips]})
    steps.append({"priority": "P2", "who": "Investigating Officer",
                  "what": "Search NCRP for complaints naming these UPI IDs / numbers to link victims & losses",
                  "how": "cybercrime.gov.in / I4C Samanvaya", "ids": []})
    return steps


def template_narrative(inv: Investigation) -> str:
    r = inv.report
    op = r["operation"]
    pay = [t["value"] for t in r["targets"] if t["type"] in ("upi", "bank_account", "crypto")]
    ph = [t["value"] for t in r["targets"] if t["type"] in ("phone", "whatsapp", "telegram")]
    brands = ", ".join(b.upper() for b in r["impersonated_brands"]) or "no specific brand"
    s = (f"The reported link {r['seed']} leads to {r['seed_domain']}, assessed as {r['verdict']} "
         f"(risk {r['score']}/100). ")
    if len(op["domains"]) > 1:
        s += (f"Infrastructure analysis ties it to {len(op['domains']) - 1} other sites run by the same operation "
              f"({', '.join(d for d in op['domains'] if d != r['seed_domain'])}), linked through "
              f"{len(op['shared_fingerprints'])} shared fingerprints such as common payment IDs, contact numbers "
              f"and tracking codes. ")
    s += f"The operation impersonates {brands} to harvest banking credentials and collect small 'fees'. "
    if pay:
        s += f"Victim money flows to {len(pay)} payment endpoints ({', '.join(pay[:4])}{'…' if len(pay) > 4 else ''}). "
    if ph:
        s += f"Victims are handled over {len(ph)} phone / chat channels. "
    s += "Freezing the payment IDs and blocking the numbers listed below is the fastest way to stop further losses."
    return s


async def llm_narrative(inv: Investigation) -> tuple[str, str]:
    key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
    if not key:
        return template_narrative(inv), "template"
    model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    facts = {k: inv.report[k] for k in ("seed", "seed_domain", "score", "verdict", "operation",
                                        "impersonated_brands", "targets", "top_signals")}
    prompt = ("You are a cyber-crime analyst writing the executive summary of a case file for Indian police. "
              "Use ONLY the facts in the JSON; do not invent names, amounts or victims. 150-220 words, plain "
              "English, no markdown, no headings. Explain what the scam does, how the sites are linked, where "
              "the money goes, and what to act on first.\n\nFACTS:\n" + json.dumps(facts, default=str)[:30000])
    try:
        async with httpx.AsyncClient(timeout=25) as c:
            r = await c.post(f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                             params={"key": key},
                             json={"contents": [{"parts": [{"text": prompt}]}],
                                   "generationConfig": {"temperature": 0.2}})
            r.raise_for_status()
            text = r.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
            return text, f"gemini:{model}"
    except Exception:
        return template_narrative(inv), "template"


def _found_via(inv: Investigation, n) -> str:
    if n.value == inv.report.get("seed_domain"):
        return "reported link"
    for e, nb in inv.graph.neighbors(n.id):
        if nb.type == "url":
            for e2, _ in inv.graph.neighbors(nb.id):
                if e2.relation == "exfiltrates_to" and e2.target == nb.id:
                    return "stolen-data destination (form action)"
                if e2.relation == "redirects_to" and e2.target == nb.id:
                    return "redirect chain"
    return "linked infrastructure"


async def render_case(inv: Investigation) -> str:
    if "narrative" not in inv.report:
        inv.report["narrative"], inv.report["narrative_source"] = await llm_narrative(inv)
    g = inv.graph
    evidence = []
    for n in g.nodes.values():
        for e in n.evidence:
            evidence.append({"node": n.value, "type": n.type, **e.__dict__})
    evidence.sort(key=lambda e: e["captured_at"])
    domains = []
    for d in inv.report["operation"]["domains"]:
        n = g.nodes[f"domain:{d}"]
        nb = g.neighbors(n.id)
        domains.append({
            "name": d, "score": inv.report["operation"]["domain_scores"].get(d),
            "created": (n.attrs.get("created") or "")[:10], "age": n.attrs.get("age_days"),
            "ips": [x.value for _, x in nb if x.type == "ip"],
            "registrar": next((x.value for _, x in nb if x.type == "registrar"), None),
            "brands": [x.value.upper() for _, x in nb if x.type == "brand"],
            "via": n.attrs.get("discovered_by") or _found_via(inv, n),
            "signals": [s["detail"] for s in n.signals],
        })
    # Link matrix: which site shares which fingerprint (the attribution proof).
    fp = inv.fingerprints()
    cols = inv.report["operation"]["domains"]
    rows = []
    for f in inv.report["operation"]["shared_fingerprints"]:
        if f["type"] == "infra":
            continue
        fid = f"{f['type']}:{f['value']}"
        rows.append({**f, "cells": [fid in fp.get(f"domain:{d}", set()) for d in cols]})
    seed = inv.report["seed_domain"]
    domains.sort(key=lambda d: (d["name"] != seed, -(d["score"] or 0)))
    return env.get_template("case.html").render(
        r=inv.report, inv=inv, domains=domains, matrix_cols=cols, matrix_rows=rows, evidence=evidence, laws=legal_sections(inv),
        actions=action_plan(inv), generated=datetime.now(timezone.utc).strftime("%d %b %Y %H:%M UTC"),
        graph_json=json.dumps(g.to_dict()))


async def bundle(inv: Investigation) -> bytes:
    html = await render_case(inv)
    buf = io.BytesIO()
    files: dict[str, bytes] = {
        "case.html": html.encode(),
        "report.json": json.dumps(inv.report, indent=2, default=str).encode(),
        "graph.json": json.dumps(inv.graph.to_dict(), indent=2, default=str).encode(),
        "events.jsonl": "\n".join(json.dumps(e, default=str) for e in inv.graph.log).encode(),
    }
    for digest, raw in inv.graph.raw.items():
        files[f"evidence/{digest}.bin"] = raw
    manifest = "".join(f"{hashlib.sha256(b).hexdigest()}  {name}\n" for name, b in sorted(files.items()))
    files["MANIFEST.sha256"] = manifest.encode()
    files["README.txt"] = (
        f"Scam Graph case {inv.id}\nSeed: {inv.seed}\nMode: {inv.mode}\n"
        "Verify integrity:  sha256sum -c MANIFEST.sha256\n"
        "evidence/<sha256>.bin are raw captures; their file name IS their hash.\n").encode()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, b in files.items():
            z.writestr(name, b)
    return buf.getvalue()
