# Scam Graph — one link → the whole operation → a case file police can act on

Paste a single scam link (from an SMS, WhatsApp or email). Scam Graph follows it, captures evidence, maps the
infrastructure behind it, **pivots to every other site run by the same operator**, and produces a
police-ready case file with a prioritised action plan and a SHA-256-verified evidence bundle.

## Run it

```bash
./run.sh                    # installs deps, builds UI once, serves http://localhost:8000
# optional: AI-written executive summary
export GEMINI_API_KEY=...   # falls back to a deterministic template without it
```

Dev mode: `uvicorn app.main:app --reload` + `cd frontend && npm run dev` (Vite proxies `/api`).
Tests: `python -m pytest -q tests` (9 tests: extraction, clustering, false-positive control, evidence integrity).

**Demo vs Live.** *Demo* replays a recorded, fully fictional scam network (works with no Wi-Fi on stage).
*Live* runs the same engine against real DNS, RDAP/WHOIS, Certificate Transparency (crt.sh), ip-api and
reverse-IP lookups. Add `SHODAN_API_KEY` to enable live favicon pivots.

## How it works

```
seed URL ─► url.fetch ── redirects (HTTP / meta / JS) · page snapshot (sha256) · IOC extraction
              │            UPI · +91 phones · WhatsApp · Telegram · bank a/c + IFSC · crypto · GA/Pixel IDs
              │            form-action exfil endpoints · favicon (Shodan-compatible mmh3)
              ▼
           domain.profile ── brand impersonation (token / homoglyph / typosquat) · TLD · DNS · RDAP age, registrar, abuse
           domain.ct      ── Certificate Transparency subdomains
           ip.profile     ── ASN, country, hosting · ip.reverse ── co-hosted sites
           pivot.analytics / pivot.favicon ── other sites with the same tracking ID / phishing kit
           domain.crawl   ── fetch newly found sites so their UPI IDs & phones join the graph
              ▼
        Attribution clustering (union-find over shared fingerprints) → "Operation"
        Risk scoring (explainable signals) → targets ranked by how fast they stop money
              ▼
        Case file (HTML → PDF) + evidence bundle (.zip, MANIFEST.sha256)
```

### Engineering choices worth asking about
- **Bounded concurrent BFS** — layer-by-layer expansion with depth & node budgets, per-enricher timeouts;
  an enricher failing never kills the investigation.
- **Provenance everywhere** — every edge records which enricher produced it and with what confidence; every
  capture is stored byte-for-byte under its own SHA-256 (`evidence/<sha256>.bin`) → chain of custody.
- **False-positive control** — a shared IP alone is weak (innocent co-tenants). It only links sites that are
  independently suspicious. The demo includes an innocent recipe blog on the scam server: it appears in the
  graph but is *not* pulled into the operation (covered by a test).
- **Shorteners are never attributed** to the operator.
- **Pluggable network layer** — `LiveNet` and `FixtureNet` share one interface, so the demo runs the real engine.
- **Live UI** — Server-Sent Events with history replay (reconnect-safe), rAF-batched updates, incremental
  d3-force layout so the graph grows instead of jumping, React Flow canvas.
- **Police-first output** — UPI/bank first (NPCI/CFCFRMS freeze), then numbers (DoT Chakshu), Telegram,
  registrars/hosts; indicative IT Act 2000 / BNS 2023 / BNSS 2023 mapping; attribution matrix as proof.

## API
| Method | Path | |
|---|---|---|
| POST | `/api/investigations` | `{url, mode: demo\|live, depth, max_nodes, speed}` → `{id}` |
| GET | `/api/investigations/{id}/stream` | SSE: `node`, `edge`, `signal`, `layer`, `enrich`, `report`, `done` |
| GET | `/api/investigations/{id}` | full graph + report |
| GET | `/api/investigations/{id}/case` | printable case file |
| GET | `/api/investigations/{id}/bundle.zip` | evidence bundle with SHA-256 manifest |

## Layout
```
app/        graph.py · extract.py · net.py · enrichers.py · engine.py · casefile.py · main.py · templates/case.html
fixtures/   build_fixture.py → demo_world.json (fictional; IPs from RFC 5737 documentation range)
frontend/   React + TypeScript + Vite + React Flow
tests/
```

Legal provisions in the case file are indicative and must be confirmed by the Investigating Officer.
Automated attribution is lead material, not proof of any individual's identity.
