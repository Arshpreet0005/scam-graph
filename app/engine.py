"""Investigation engine: bounded, concurrent, layer-by-layer graph expansion,
followed by attribution clustering and risk scoring."""
from __future__ import annotations

import asyncio
import math
import time
import uuid
from collections import defaultdict

from .enrichers import ENRICHERS, Ctx
from .extract import host_of, registrable_domain
from .graph import Graph, Node, ACTIONABLE
from .net import Net

# Shared entities that tie two sites to the same operator, with attribution strength.
FINGERPRINTS = {
    "analytics_id": 0.95, "upi": 0.95, "crypto": 0.95, "bank_account": 0.95,
    "phone": 0.9, "telegram": 0.9, "whatsapp": 0.9, "email": 0.8,
    "favicon_hash": 0.7, "ip": 0.75,
}


class Investigation:
    def __init__(self, seed: str, net: Net, max_depth: int = 4, max_nodes: int = 250,
                 mode: str = "live"):
        self.id = uuid.uuid4().hex[:10]
        self.seed = seed if "://" in seed else "https://" + seed
        self.net, self.max_depth, self.max_nodes, self.mode = net, max_depth, max_nodes, mode
        self.changed = asyncio.Event()          # wakes SSE subscribers
        self.graph = Graph(on_event=lambda e: self.changed.set())
        self.started = time.time()
        self.finished: float | None = None
        self.report: dict | None = None
        self.status = "queued"

    # ------------------------------------------------------------------ run
    async def run(self):
        g = self.graph
        self.status = "running"
        g.emit("status", status="running", seed=self.seed, mode=self.mode)
        seed, _ = g.add_node("url", self.seed, depth=0, seed=True)
        ctx = Ctx(self.net, g, self.max_depth)
        frontier = [seed]
        layer = 0
        try:
            while frontier and layer <= self.max_depth:
                g.emit("layer", depth=layer, size=len(frontier))
                tasks = []
                for n in frontier:
                    for enr in ENRICHERS:
                        if n.type in enr.accepts and not (n.expanded and enr.name == "url.fetch"):
                            tasks.append(self._run_one(enr, n, ctx))
                    n.expanded = True
                results = await asyncio.gather(*tasks)
                nxt: dict[str, Node] = {}
                for new_nodes in results:
                    for nn in new_nodes:
                        if len(g.nodes) >= self.max_nodes:
                            break
                        if nn.depth <= self.max_depth and not nn.expanded:
                            nxt[nn.id] = nn
                # redirect hops share the seed's depth but still need fetching
                frontier = list(nxt.values())
                layer += 1
                if len(g.nodes) >= self.max_nodes:
                    g.emit("budget", detail=f"Node budget {self.max_nodes} reached")
                    break
            self.analyze()
            self.status = "done"
        except Exception as e:  # never kill the stream on stage
            g.emit("error", detail=repr(e))
            self.analyze()
            self.status = "done"
        self.finished = time.time()
        g.emit("done", report=self.report, elapsed=round(self.finished - self.started, 2))

    async def _run_one(self, enr, node, ctx):
        self.graph.emit("enrich", enricher=enr.name, node_id=node.id)
        try:
            return await asyncio.wait_for(enr.run(node, ctx), timeout=30)
        except Exception as e:
            self.graph.emit("enrich_error", enricher=enr.name, node_id=node.id, detail=repr(e)[:200])
            return []

    # ------------------------------------------------------------------ analysis
    def _domain_of(self, n: Node) -> str | None:
        if n.type == "domain":
            return n.id
        if n.type == "url":
            d = "domain:" + registrable_domain(host_of(n.value))
            return d if d in self.graph.nodes else None
        return None

    def fingerprints(self) -> dict[str, set[str]]:
        """domain_id -> set of fingerprint node ids it is tied to."""
        g = self.graph
        fp: dict[str, set[str]] = defaultdict(set)
        for e in g.edges.values():
            a, b = g.nodes[e.source], g.nodes[e.target]
            for x, y in ((a, b), (b, a)):
                if y.type in FINGERPRINTS:
                    if y.type == "ip" and y.attrs.get("cohosted_count", 0) >= 40:
                        continue  # generic shared hosting is not attribution
                    d = self._domain_of(x)
                    if d:
                        fp[d].add(y.id)
        return fp

    def clusters(self) -> list[dict]:
        fp = self.fingerprints()
        parent = {d: d for d in self.graph.nodes if d.startswith("domain:")}

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        g = self.graph
        owners: dict[str, list[str]] = defaultdict(list)
        for d, fps in fp.items():
            for f in fps:
                # A shared IP alone is weak (innocent co-tenants). Only count it for
                # domains that are independently suspicious -> controls false positives.
                if f.startswith("ip:") and not g.nodes[d].signals:
                    continue
                owners[f].append(d)
        # Redirect hops and form-exfil endpoints are the same campaign's infrastructure.
        for e in g.edges.values():
            if e.relation in ("redirects_to", "exfiltrates_to"):
                a, b = self._domain_of(g.nodes[e.source]), self._domain_of(g.nodes[e.target])
                if a and b and a != b and not g.nodes[a].attrs.get("shortener") \
                        and not g.nodes[b].attrs.get("shortener"):
                    owners[f"infra:{e.relation}:{a}>{b}"] += [a, b]
        links: dict[tuple, list[str]] = defaultdict(list)
        for f, ds in owners.items():
            for other in ds[1:]:
                parent[find(other)] = find(ds[0])
            if len(ds) > 1:
                for i in range(len(ds)):
                    for j in range(i + 1, len(ds)):
                        links[tuple(sorted((ds[i], ds[j])))].append(f)
        groups: dict[str, list[str]] = defaultdict(list)
        for d in parent:
            groups[find(d)].append(d)
        out = []
        for members in groups.values():
            shared = sorted({f for (a, b), fs in links.items() if a in members for f in fs})
            out.append({"domains": sorted(members), "shared": shared})
        return sorted(out, key=lambda c: -len(c["domains"]))

    @staticmethod
    def _fp_label(f: str) -> dict:
        if f.startswith("infra:"):
            _, rel, pair = f.split(":", 2)
            a, b = [x.split(":", 1)[1] for x in pair.split(">")]
            return {"type": "infra", "value": f"{a} → {b}",
                    "why": "form sends victim data to" if rel == "exfiltrates_to" else "redirects to"}
        t, v = f.split(":", 1)
        why = {"analytics_id": "same analytics/pixel ID", "favicon_hash": "same phishing-kit favicon",
               "ip": "same server", "upi": "same UPI collection ID", "phone": "same phone number",
               "telegram": "same Telegram handle", "whatsapp": "same WhatsApp", "email": "same email",
               "crypto": "same wallet", "bank_account": "same bank account"}.get(t, t)
        return {"type": t, "value": v, "why": why}

    def node_score(self, n: Node) -> int:
        return sum(s["weight"] for s in n.signals)

    def domain_score(self, did: str) -> int:
        """A domain's risk = its own signals + signals on its pages and payment sinks."""
        g = self.graph
        d = g.nodes[did]
        total = self.node_score(d)
        seen = {did}
        for e, nb in g.neighbors(did):
            if nb.type == "url" and nb.id not in seen:
                seen.add(nb.id)
                total += self.node_score(nb)
                for e2, nb2 in g.neighbors(nb.id):
                    if nb2.id not in seen and nb2.type in ("upi", "crypto", "bank_account", "url"):
                        seen.add(nb2.id)
                        total += self.node_score(nb2) // 2
        return total

    @staticmethod
    def to_100(raw: float) -> int:
        return int(round(100 * (1 - math.exp(-raw / 70))))

    def analyze(self):
        g = self.graph
        seed_dom = None
        for n in g.by_type("url"):
            if n.attrs.get("final"):
                seed_dom = self._domain_of(n)
                break
        seed_dom = seed_dom or self._domain_of(g.nodes[f"url:{self.seed.lower()}"])
        clusters = self.clusters()
        op = next((c for c in clusters if seed_dom in c["domains"]), {"domains": [seed_dom] if seed_dom else [], "shared": []})

        # Operation node: the thing the police are actually after.
        op_node = None
        if len(op["domains"]) > 1:
            op_node, _ = g.add_node("operation", f"OP-{self.id.upper()}", depth=0,
                                    label=f"Operation ({len(op['domains'])} sites)")
            for d in op["domains"]:
                g.add_edge(g.nodes[d], op_node, "part_of", "analysis.cluster", 0.9)
                if d != seed_dom:
                    g.add_signal(g.nodes[d], "SAME_OPERATION", 20,
                                 "Shares payment/contact/tracking infrastructure with the reported link")

        dom_scores = {d: self.domain_score(d) for d in op["domains"]}
        seed_raw = dom_scores.get(seed_dom, 0) if seed_dom else 0
        op_raw = seed_raw + 0.35 * sum(v for k, v in dom_scores.items() if k != seed_dom)
        score = self.to_100(op_raw)
        verdict = ("CONFIRMED SCAM" if score >= 80 else "HIGHLY SUSPICIOUS" if score >= 60
                   else "SUSPICIOUS" if score >= 35 else "LOW RISK")

        # Actionable targets, ordered by how fast they stop the money.
        priority = ["upi", "bank_account", "crypto", "phone", "whatsapp", "telegram", "domain", "ip", "email"]
        op_set = set(op["domains"])
        targets = []
        for ntype in priority:
            for n in g.by_type(ntype):
                linked = n.id in op_set or any(
                    self._domain_of(nb) in op_set for _, nb in g.neighbors(n.id)
                ) or (ntype == "ip" and any(nb.id in op_set for _, nb in g.neighbors(n.id)))
                if not linked:
                    continue
                extra = {}
                if ntype == "domain":
                    reg = next((nb for _, nb in g.neighbors(n.id) if nb.type == "registrar"), None)
                    if reg:
                        extra = {"registrar": reg.value, "abuse": reg.attrs.get("abuse_email")}
                if ntype == "ip":
                    extra = {"isp": n.attrs.get("isp"), "country": n.attrs.get("country"),
                             "abuse": n.attrs.get("abuse_email")}
                if ntype == "upi":
                    extra = {"psp_handle": n.value.split("@")[-1]}
                targets.append({"id": n.id, "type": ntype, "value": n.value,
                                "action": ACTIONABLE[ntype], **extra,
                                "seen_on": sorted({self._domain_of(nb).split(":", 1)[1]
                                                   for _, nb in g.neighbors(n.id) if self._domain_of(nb)})})

        brands = sorted({n.value for n in g.by_type("brand")})
        signals = []
        for n in g.nodes.values():
            for s in n.signals:
                signals.append({**s, "node": n.id})
        signals.sort(key=lambda s: -s["weight"])

        self.report = {
            "id": self.id, "seed": self.seed, "mode": self.mode,
            "seed_domain": seed_dom.split(":", 1)[1] if seed_dom else None,
            "score": score, "verdict": verdict,
            "operation": {"id": op_node.value if op_node else None,
                          "domains": [d.split(":", 1)[1] for d in op["domains"]],
                          "shared_fingerprints": [self._fp_label(f) for f in op["shared"]],
                          "domain_scores": {k.split(":", 1)[1]: self.to_100(v) for k, v in dom_scores.items()}},
            "impersonated_brands": brands,
            "targets": targets,
            "top_signals": signals[:25],
            "clusters": [c for c in clusters if len(c["domains"]) > 1],
            "stats": {"nodes": len(g.nodes), "edges": len(g.edges),
                      "evidence_items": sum(len(n.evidence) for n in g.nodes.values()),
                      "elapsed_s": round(time.time() - self.started, 2)},
        }
        g.emit("report", report=self.report)
        return self.report
