"""Network layer. LiveNet talks to the internet; FixtureNet replays a recorded scam network.

Every enricher goes through this interface, so the whole engine runs identically in
demo mode (no Wi-Fi needed on stage) and live mode.
"""
from __future__ import annotations

import asyncio
import base64
import json
import struct
from dataclasses import dataclass


@dataclass
class HttpResult:
    url: str
    status: int
    headers: dict
    body: bytes
    redirect_chain: list[str]


class Net:
    async def http_get(self, url: str) -> HttpResult | None: ...
    async def dns(self, name: str, rtype: str) -> list[str]: ...
    async def rdap_domain(self, domain: str) -> dict | None: ...
    async def ip_info(self, ip: str) -> dict | None: ...
    async def reverse_ip(self, ip: str) -> list[str]: ...
    async def ct_subdomains(self, domain: str) -> list[str]: ...
    async def analytics_pivot(self, tracking_id: str) -> list[str]: ...
    async def favicon_pivot(self, fav_hash: str) -> list[str]: ...


# ---------------------------------------------------------------- live
class LiveNet(Net):
    UA = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Mobile Safari/537.36"

    def __init__(self, timeout: float = 10.0):
        import httpx
        self.client = httpx.AsyncClient(timeout=timeout, follow_redirects=False,
                                        headers={"User-Agent": self.UA}, verify=True)
        self.sem = asyncio.Semaphore(8)

    async def http_get(self, url):
        chain = [url]
        async with self.sem:
            try:
                for _ in range(10):
                    r = await self.client.get(chain[-1])
                    loc = r.headers.get("location")
                    if r.is_redirect and loc:
                        chain.append(str(r.url.join(loc)))
                        continue
                    # meta refresh / JS location redirect (common in scam kits)
                    body = r.content[:2_000_000]
                    import re
                    m = re.search(rb"""(?:http-equiv=["']refresh["'][^>]*url=|location(?:\.href)?\s*=\s*["'])([^"'>\s]+)""", body, re.I)
                    if m and len(chain) < 10:
                        nxt = str(r.url.join(m.group(1).decode(errors="ignore")))
                        if nxt not in chain and nxt.startswith("http"):
                            chain.append(nxt)
                            continue
                    return HttpResult(str(r.url), r.status_code, dict(r.headers), body, chain)
            except Exception:
                return None
        return None

    async def dns(self, name, rtype):
        import dns.asyncresolver
        try:
            ans = await dns.asyncresolver.resolve(name, rtype, lifetime=5)
            return [a.to_text().rstrip(".") for a in ans]
        except Exception:
            return []

    async def _json(self, url):
        async with self.sem:
            try:
                r = await self.client.get(url, follow_redirects=True)
                return r.json() if r.status_code == 200 else None
            except Exception:
                return None

    async def rdap_domain(self, domain):
        return await self._json(f"https://rdap.org/domain/{domain}")

    async def ip_info(self, ip):
        j = await self._json(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,org,as,asname,hosting")
        return j if j and j.get("status") == "success" else None

    async def reverse_ip(self, ip):
        async with self.sem:
            try:
                r = await self.client.get(f"https://api.hackertarget.com/reverseiplookup/?q={ip}")
                lines = [l.strip() for l in r.text.splitlines() if "." in l and " " not in l]
                return lines[:50]
            except Exception:
                return []

    async def ct_subdomains(self, domain):
        j = await self._json(f"https://crt.sh/?q=%25.{domain}&output=json")
        names = set()
        for row in j or []:
            for n in str(row.get("name_value", "")).split("\n"):
                n = n.strip().lstrip("*.").lower()
                if n.endswith(domain):
                    names.add(n)
        return sorted(names)[:50]

    async def analytics_pivot(self, tracking_id):
        # Reverse-analytics needs a commercial index (BuiltWith / SpyOnWeb / PublicWWW).
        # Hook your key in here; returning [] keeps live mode honest.
        return []

    async def favicon_pivot(self, fav_hash):
        # Shodan `http.favicon.hash:<hash>` — requires SHODAN_API_KEY.
        import os
        key = os.getenv("SHODAN_API_KEY")
        if not key:
            return []
        j = await self._json(f"https://api.shodan.io/shodan/host/search?key={key}&query=http.favicon.hash:{fav_hash}")
        hosts = set()
        for m in (j or {}).get("matches", []):
            for h in m.get("hostnames", []):
                hosts.add(h)
        return sorted(hosts)[:50]


def favicon_mmh3(data: bytes) -> int:
    """Shodan-compatible favicon hash: mmh3(base64 with newlines every 76 chars)."""
    b64 = base64.encodebytes(data)
    return _mmh3_32(b64)


def _mmh3_32(data: bytes, seed: int = 0) -> int:
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed
    n = len(data) // 4
    for i in range(n):
        k = struct.unpack_from("<I", data, i * 4)[0]
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[n * 4:]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if tail:
        k ^= tail[0]
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= len(data)
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h - 0x100000000 if h & 0x80000000 else h


# ---------------------------------------------------------------- fixture
class FixtureNet(Net):
    """Replays a recorded world from a JSON fixture with realistic latency."""

    def __init__(self, world: dict, latency: float = 0.25):
        self.w = world
        self.latency = latency

    async def _sleep(self):
        if self.latency:
            await asyncio.sleep(self.latency)

    async def http_get(self, url):
        await self._sleep()
        chain = [url]
        while chain[-1] in self.w.get("redirects", {}) and len(chain) < 10:
            chain.append(self.w["redirects"][chain[-1]])
        page = self.w.get("pages", {}).get(chain[-1])
        if page is None:
            return None
        body = page["body"].encode() if "body" in page else base64.b64decode(page["b64"])
        return HttpResult(chain[-1], page.get("status", 200), page.get("headers", {}), body, chain)

    async def dns(self, name, rtype):
        await self._sleep()
        return self.w.get("dns", {}).get(name, {}).get(rtype, [])

    async def rdap_domain(self, domain):
        await self._sleep()
        return self.w.get("rdap", {}).get(domain)

    async def ip_info(self, ip):
        await self._sleep()
        return self.w.get("ipinfo", {}).get(ip)

    async def reverse_ip(self, ip):
        await self._sleep()
        return self.w.get("reverse_ip", {}).get(ip, [])

    async def ct_subdomains(self, domain):
        await self._sleep()
        return self.w.get("ct", {}).get(domain, [])

    async def analytics_pivot(self, tracking_id):
        await self._sleep()
        return self.w.get("analytics", {}).get(tracking_id, [])

    async def favicon_pivot(self, fav_hash):
        await self._sleep()
        return self.w.get("favicon", {}).get(str(fav_hash), [])

    @classmethod
    def load(cls, path: str, **kw):
        """Loads a fixture; '@days_ago:N' strings become ISO dates relative to now,
        so 'registered 9 days ago' stays true whenever the demo runs."""
        import re
        from datetime import datetime, timedelta, timezone
        with open(path) as f:
            raw = f.read()
        now = datetime.now(timezone.utc)
        raw = re.sub(r"@days_ago:(\d+)",
                     lambda m: (now - timedelta(days=int(m.group(1)))).strftime("%Y-%m-%dT%H:%M:%SZ"), raw)
        return cls(json.loads(raw), **kw)
