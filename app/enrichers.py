"""Enrichers ("transforms"): each takes a node and grows the graph around it.

An enricher declares which node types it accepts. The engine schedules it for every
matching node until the depth / node budget runs out.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from urllib.parse import urljoin

from .extract import (SHORTENERS, SUSPICIOUS_TLDS, credential_hits, extract_entities,
                      host_of, impersonated_brands, registrable_domain, urgency_hits, BRANDS)
from .graph import Graph, Node
from .net import Net, favicon_mmh3

CHEAP_HOSTING_HINTS = ("hostinger", "namecheap", "contabo", "hetzner", "digitalocean",
                       "ovh", "cloudflare", "alibaba", "tencent", "bulletproof", "frantech",
                       "hostwinds", "vultr", "choopa", "m247")
PRIVACY_HINTS = ("privacy", "redacted", "withheld", "proxy", "whoisguard", "protect",
                 "domains by proxy", "data protected")


class Ctx:
    def __init__(self, net: Net, graph: Graph, max_depth: int):
        self.net, self.g, self.max_depth = net, graph, max_depth


class Enricher:
    name = "base"
    accepts: tuple[str, ...] = ()

    async def run(self, node: Node, ctx: Ctx) -> list[Node]:
        raise NotImplementedError


def _child(ctx: Ctx, parent: Node, ntype: str, value: str, relation: str, via: str,
           confidence: float = 1.0, **attrs) -> tuple[Node, bool]:
    n, new = ctx.g.add_node(ntype, value, depth=parent.depth + 1, **attrs)
    ctx.g.add_edge(parent, n, relation, via, confidence)
    return n, new


# --------------------------------------------------------------------------- URL
class UrlFetch(Enricher):
    """Follow redirects (HTTP, meta, JS), capture the page, extract IOCs."""
    name = "url.fetch"
    accepts = ("url",)

    async def run(self, node, ctx):
        g, out = ctx.g, []
        host = host_of(node.value)
        if host in SHORTENERS:
            g.add_signal(node, "SHORTENER", 10, f"Link hidden behind URL shortener {host}")
        res = await ctx.net.http_get(node.value)
        if res is None:
            g.add_signal(node, "UNREACHABLE", 0, "Page did not respond (taken down or geo-blocked)")
            d, new = _child(ctx, node, "domain", registrable_domain(host), "hosted_on", self.name)
            return [d] if new else []

        # redirect chain -> url nodes
        prev = node
        for hop in res.redirect_chain[1:]:
            n, new = _child(ctx, prev, "url", hop, "redirects_to", self.name)
            n.depth = prev.depth  # redirects do not cost depth
            prev = n
        final = prev
        if len(res.redirect_chain) > 2:
            g.add_signal(node, "REDIRECT_CHAIN", 10, f"{len(res.redirect_chain) - 1} redirect hops to hide destination")
        final.attrs.update(status=res.status, final=True)
        text = res.body.decode("utf-8", errors="ignore")
        title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        final.attrs["title"] = title.group(1).strip()[:160] if title else None
        g.store_evidence(final, f"HTTP GET {res.url} -> {res.status}", res.body,
                         f"Page snapshot ({len(res.body)} bytes)")
        final.expanded = True  # we have processed its content here

        # content signals
        urg = urgency_hits(text)
        if urg:
            g.add_signal(final, "URGENCY_LURE", min(25, 5 * len(urg)), "Pressure language: " + ", ".join(urg[:6]))
        cred = credential_hits(text)
        if cred:
            g.add_signal(final, "CREDENTIAL_HARVEST", 30, "Collects sensitive data: " + ", ".join(cred[:6]))
        forms = re.findall(r"<form[^>]*action=[\"']([^\"']+)", text, re.I)
        for f in forms:
            tgt = urljoin(res.url, f)
            if host_of(tgt) and host_of(tgt) != host_of(res.url):
                n, _ = _child(ctx, final, "url", tgt, "exfiltrates_to", self.name)
                g.add_signal(n, "EXFIL_ENDPOINT", 30, "Form posts victim data to a different host")
                out.append(n)

        ents = extract_entities(text, res.url)
        mapping = [("upi", "collects_payment_via"), ("phone", "lists_contact"),
                   ("telegram", "links_telegram"), ("whatsapp", "links_whatsapp"),
                   ("email", "lists_contact"), ("crypto", "collects_payment_via"),
                   ("bank_account", "collects_payment_via"), ("analytics_id", "tracked_by")]
        for key, rel in mapping:
            for v in sorted(ents[key]):
                attrs = {}
                if key == "bank_account" and ents["ifsc"]:
                    attrs["ifsc"] = sorted(ents["ifsc"])[0]
                n, new = _child(ctx, final, key, v, rel, self.name, **attrs)
                if key in ("upi", "crypto", "bank_account"):
                    g.add_signal(n, "PAYMENT_SINK", 25, "Where victims' money is sent")
                if new:
                    out.append(n)

        # favicon fingerprint
        fav_url = urljoin(res.url, sorted(ents["favicon"])[0]) if ents["favicon"] else urljoin(res.url, "/favicon.ico")
        fav = await ctx.net.http_get(fav_url)
        if fav and fav.status == 200 and fav.body and not fav.body.lstrip().startswith(b"<"):
            h = str(favicon_mmh3(fav.body))
            n, new = _child(ctx, final, "favicon_hash", h, "uses_favicon", self.name)
            g.store_evidence(n, f"HTTP GET {fav_url}", fav.body, "Favicon bytes (mmh3 / Shodan-compatible)")
            if new:
                out.append(n)

        # domain of every hop
        for url_node in [node] + [g.nodes[f"url:{h.lower()}"] for h in res.redirect_chain[1:] if f"url:{h.lower()}" in g.nodes]:
            h = host_of(url_node.value)
            if not h:
                continue
            reg = registrable_domain(h)
            d, new = _child(ctx, url_node, "domain", reg, "hosted_on", self.name)
            if h != reg:
                d.attrs.setdefault("subdomains", [])
                if h not in d.attrs["subdomains"]:
                    d.attrs["subdomains"].append(h)
            if new:
                out.append(d)
        return out


# --------------------------------------------------------------------------- DOMAIN
class DomainProfile(Enricher):
    """Brand impersonation, TLD, DNS, WHOIS/RDAP age & registrar."""
    name = "domain.profile"
    accepts = ("domain",)

    async def run(self, node, ctx):
        g, out, d = ctx.g, [], node.value
        if d in SHORTENERS:
            node.attrs["shortener"] = True
            return []

        for brand, how in impersonated_brands(d):
            b, _ = _child(ctx, node, "brand", brand, "impersonates", self.name,
                          official_domain=BRANDS[brand])
            g.add_signal(node, "BRAND_IMPERSONATION", 35,
                         f"Impersonates {brand.upper()} ({how}); official site is {BRANDS[brand]}")
        tld = d.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            g.add_signal(node, "CHEAP_TLD", 10, f".{tld} is heavily abused and costs < ₹100")

        # DNS
        a = await ctx.net.dns(d, "A")
        for ip in a:
            n, new = _child(ctx, node, "ip", ip, "resolves_to", self.name)
            if new:
                out.append(n)
        for ns in await ctx.net.dns(d, "NS"):
            n, _ = _child(ctx, node, "nameserver", ns.lower(), "uses_ns", self.name)
        mx = await ctx.net.dns(d, "MX")
        if mx:
            node.attrs["mx"] = mx

        # RDAP
        rd = await ctx.net.rdap_domain(d)
        if rd:
            g.store_evidence(node, f"RDAP {d}", repr(rd).encode(), "Registration record (RDAP)")
            created = None
            for ev in rd.get("events", []):
                if ev.get("eventAction") == "registration":
                    created = ev.get("eventDate")
            if created:
                node.attrs["created"] = created
                try:
                    dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                    age = (datetime.now(timezone.utc) - dt).days
                    node.attrs["age_days"] = age
                    if age < 30:
                        g.add_signal(node, "NEWLY_REGISTERED", 30, f"Domain registered {age} days ago")
                    elif age < 180:
                        g.add_signal(node, "YOUNG_DOMAIN", 15, f"Domain registered {age} days ago")
                except ValueError:
                    pass
            for ent in rd.get("entities", []):
                roles = ent.get("roles", [])
                vcard = ent.get("vcardArray", [None, []])[1] if ent.get("vcardArray") else []
                fn = next((v[3] for v in vcard if v[0] == "fn"), None)
                email = next((v[3] for v in vcard if v[0] == "email"), None)
                if "registrar" in roles and fn:
                    r, _ = _child(ctx, node, "registrar", fn, "registered_with", self.name)
                    abuse = None
                    for sub in ent.get("entities", []):
                        if "abuse" in sub.get("roles", []):
                            sv = sub.get("vcardArray", [None, []])[1]
                            abuse = next((v[3] for v in sv if v[0] == "email"), None)
                    if abuse:
                        r.attrs["abuse_email"] = abuse
                if "registrant" in roles:
                    blob = f"{fn} {email}".lower()
                    if any(h in blob for h in PRIVACY_HINTS) or not fn:
                        g.add_signal(node, "HIDDEN_OWNER", 10, "Registrant hidden behind privacy proxy")
                    if email and not any(h in email.lower() for h in PRIVACY_HINTS):
                        n, new = _child(ctx, node, "email", email.lower(), "registered_by", self.name)
                        if new:
                            out.append(n)
        return out


class CertTransparency(Enricher):
    """Certificate Transparency logs reveal sibling subdomains of the kit."""
    name = "domain.ct"
    accepts = ("domain",)

    async def run(self, node, ctx):
        if node.attrs.get("shortener"):
            return []
        subs = await ctx.net.ct_subdomains(node.value)
        subs = [s for s in subs if s != node.value]
        if subs:
            cur = node.attrs.setdefault("subdomains", [])
            for s in subs:
                if s not in cur:
                    cur.append(s)
            ctx.g.emit("node_update", node=node.to_dict())
            if len(subs) >= 3:
                ctx.g.add_signal(node, "MANY_SUBDOMAINS", 5, f"{len(subs)} subdomains in CT logs (campaign rotation)")
        return []


# --------------------------------------------------------------------------- IP
class IpProfile(Enricher):
    name = "ip.profile"
    accepts = ("ip",)

    async def run(self, node, ctx):
        g, out = ctx.g, []
        info = await ctx.net.ip_info(node.value)
        if info:
            node.attrs.update(country=info.get("country"), city=info.get("city"),
                              isp=info.get("isp"), org=info.get("org"), hosting=info.get("hosting"),
                              abuse_email=info.get("abuse"))
            asn = (info.get("as") or "").split(" ")[0]
            if asn:
                a, _ = _child(ctx, node, "asn", asn, "announced_by", self.name,
                              name=info.get("asname") or info.get("isp"), country=info.get("country"))
            blob = f"{info.get('isp')} {info.get('org')} {info.get('asname')}".lower()
            if any(h in blob for h in CHEAP_HOSTING_HINTS):
                g.add_signal(node, "BUDGET_HOSTING", 5, f"Hosted on {info.get('isp')} — frequently abused")
            if info.get("country") and info.get("country") != "India":
                g.add_signal(node, "OFFSHORE_HOSTING", 5, f"Hosted in {info.get('country')} — slows Indian legal process")
        return out


class ReverseIp(Enricher):
    """Co-hosted domains on the same IP: the campaign's other faces."""
    name = "ip.reverse"
    accepts = ("ip",)
    SHARED_HOSTING_CUTOFF = 40  # above this the IP is generic shared hosting -> weak signal

    async def run(self, node, ctx):
        doms = await ctx.net.reverse_ip(node.value)
        out = []
        if not doms:
            return out
        weak = len(doms) >= self.SHARED_HOSTING_CUTOFF
        node.attrs["cohosted_count"] = len(doms)
        for h in doms[:25]:
            reg = registrable_domain(h)
            d, new = ctx.g.add_node("domain", reg, depth=node.depth + 1)
            ctx.g.add_edge(d, node, "resolves_to", self.name, 0.4 if weak else 0.8)
            if new:
                d.attrs["discovered_by"] = "reverse-ip"
                out.append(d)
        return out


# --------------------------------------------------------------------------- PIVOTS
class AnalyticsPivot(Enricher):
    """Same Google Analytics / Pixel ID => same operator. Strongest attribution pivot."""
    name = "pivot.analytics"
    accepts = ("analytics_id",)

    async def run(self, node, ctx):
        out = []
        for h in await ctx.net.analytics_pivot(node.value):
            d, new = ctx.g.add_node("domain", registrable_domain(h), depth=node.depth + 1)
            if new:
                d.attrs["discovered_by"] = "analytics-id"
            ctx.g.add_edge(d, node, "tracked_by", self.name, 0.95)
            if new:
                out.append(d)
        if out:
            ctx.g.add_signal(node, "SHARED_OPERATOR", 20,
                             f"Same tracking ID on {len(out)} other sites — single operator")
        return out


class FaviconPivot(Enricher):
    name = "pivot.favicon"
    accepts = ("favicon_hash",)

    async def run(self, node, ctx):
        out = []
        for h in await ctx.net.favicon_pivot(node.value):
            d, new = ctx.g.add_node("domain", registrable_domain(h), depth=node.depth + 1)
            if new:
                d.attrs["discovered_by"] = "favicon-hash"
            ctx.g.add_edge(d, node, "uses_favicon", self.name, 0.7)
            if new:
                out.append(d)
        if out:
            ctx.g.add_signal(node, "KIT_REUSE", 15, f"Same phishing-kit favicon on {len(out)} other sites")
        return out


class SiteCrawl(Enricher):
    """Domains discovered via pivots get their landing page fetched, so their payment
    sinks, phones and Telegram handles join the graph and link the clusters."""
    name = "domain.crawl"
    accepts = ("domain",)

    async def run(self, node, ctx):
        if node.attrs.get("shortener"):
            return []
        # skip domains already reached through a fetched URL
        if any(e.relation == "hosted_on" and e.target == node.id for e in ctx.g.edges.values()):
            return []
        url = f"https://{node.value}/"
        u, new = _child(ctx, node, "url", url, "serves", self.name)
        if not new:
            return []
        return [u]


ENRICHERS: list[Enricher] = [UrlFetch(), DomainProfile(), CertTransparency(), IpProfile(),
                             ReverseIp(), AnalyticsPivot(), FaviconPivot(), SiteCrawl()]
