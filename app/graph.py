"""Typed evidence graph with provenance on every node and edge."""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Callable

NODE_TYPES = {
    "url", "domain", "ip", "asn", "registrar", "nameserver", "email", "phone",
    "upi", "telegram", "whatsapp", "crypto", "bank_account", "analytics_id",
    "favicon_hash", "brand", "certificate", "operation",
}

# Entity types a police officer can actually act on, with the agency that can act.
ACTIONABLE = {
    "upi": "NPCI / PSP bank — freeze & trace VPA",
    "phone": "DoT via Sanchar Saathi (Chakshu) — block SIM & IMEI",
    "telegram": "Telegram abuse — channel takedown & subscriber data",
    "whatsapp": "Meta LE portal — account data & ban",
    "bank_account": "Bank nodal officer — freeze account",
    "crypto": "Exchange compliance / FIU-IND — trace wallet",
    "domain": "Registrar abuse desk — suspend domain",
    "ip": "Hosting provider abuse desk — takedown & logs",
    "email": "Mail provider — account data",
}


def node_id(ntype: str, value: str) -> str:
    return f"{ntype}:{value.strip().lower()}"


@dataclass
class Evidence:
    source: str          # e.g. "http GET https://..."
    captured_at: float
    sha256: str
    summary: str
    raw_ref: str | None = None  # key into the evidence store


@dataclass
class Node:
    id: str
    type: str
    value: str
    depth: int = 0
    attrs: dict[str, Any] = field(default_factory=dict)
    signals: list[dict] = field(default_factory=list)   # risk signals
    evidence: list[Evidence] = field(default_factory=list)
    expanded: bool = False

    def to_dict(self) -> dict:
        d = asdict(self)
        d["risk"] = sum(s["weight"] for s in self.signals)
        d["actionable"] = ACTIONABLE.get(self.type)
        return d


@dataclass
class Edge:
    source: str
    target: str
    relation: str
    via: str             # enricher that produced it
    confidence: float = 1.0

    @property
    def id(self) -> str:
        return f"{self.source}|{self.relation}|{self.target}"


class Graph:
    def __init__(self, on_event: Callable[[dict], None] | None = None):
        self.nodes: dict[str, Node] = {}
        self.edges: dict[str, Edge] = {}
        self.raw: dict[str, bytes] = {}          # evidence store: sha256 -> bytes
        self.log: list[dict] = []
        self._on_event = on_event or (lambda e: None)

    # -- events -----------------------------------------------------------
    def emit(self, kind: str, **payload):
        ev = {"kind": kind, "t": time.time(), **payload}
        self.log.append(ev)
        self._on_event(ev)

    # -- mutation ---------------------------------------------------------
    def add_node(self, ntype: str, value: str, depth: int = 0, **attrs) -> tuple[Node, bool]:
        assert ntype in NODE_TYPES, ntype
        nid = node_id(ntype, value)
        if nid in self.nodes:
            n = self.nodes[nid]
            n.attrs.update({k: v for k, v in attrs.items() if v is not None})
            n.depth = min(n.depth, depth)
            return n, False
        n = Node(id=nid, type=ntype, value=value.strip(), depth=depth,
                 attrs={k: v for k, v in attrs.items() if v is not None})
        self.nodes[nid] = n
        self.emit("node", node=n.to_dict())
        return n, True

    def add_edge(self, src: Node, dst: Node, relation: str, via: str, confidence: float = 1.0):
        e = Edge(src.id, dst.id, relation, via, confidence)
        if e.id not in self.edges and src.id != dst.id:
            self.edges[e.id] = e
            self.emit("edge", edge={**asdict(e), "id": e.id})
        return e

    def add_signal(self, node: Node, code: str, weight: int, detail: str):
        if any(s["code"] == code for s in node.signals):
            return
        node.signals.append({"code": code, "weight": weight, "detail": detail})
        self.emit("signal", node_id=node.id, code=code, weight=weight, detail=detail)

    def store_evidence(self, node: Node, source: str, raw: bytes, summary: str) -> Evidence:
        digest = hashlib.sha256(raw).hexdigest()
        self.raw[digest] = raw
        ev = Evidence(source=source, captured_at=time.time(), sha256=digest,
                      summary=summary, raw_ref=digest)
        node.evidence.append(ev)
        return ev

    # -- queries ----------------------------------------------------------
    def neighbors(self, nid: str) -> list[tuple[Edge, Node]]:
        out = []
        for e in self.edges.values():
            if e.source == nid:
                out.append((e, self.nodes[e.target]))
            elif e.target == nid:
                out.append((e, self.nodes[e.source]))
        return out

    def by_type(self, ntype: str) -> list[Node]:
        return [n for n in self.nodes.values() if n.type == ntype]

    def to_dict(self) -> dict:
        return {
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [{**asdict(e), "id": e.id} for e in self.edges.values()],
        }
