"""FastAPI app: start investigations, stream the graph live over SSE, export case files."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, Response, StreamingResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .casefile import bundle, render_case
from .engine import Investigation
from .net import FixtureNet, LiveNet

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "fixtures" / "demo_world.json"
DIST = ROOT / "frontend" / "dist"

app = FastAPI(title="Scam Graph", version="1.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
INVESTIGATIONS: dict[str, Investigation] = {}
DEMO_SEEDS = ["https://bit.ly/sbi-kyc-24", "https://hdfc-reward-points.top/",
              "https://pmkisan-refund-status.xyz/"]


class StartReq(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    mode: str = Field("demo", pattern="^(demo|live)$")
    depth: int = Field(4, ge=1, le=6)
    max_nodes: int = Field(250, ge=20, le=1000)
    speed: float = Field(1.0, ge=0, le=5)   # demo latency multiplier (0 = instant)


@app.get("/api/health")
def health():
    return {"ok": True, "gemini": bool(os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")),
            "investigations": len(INVESTIGATIONS)}


@app.get("/api/demo/seeds")
def demo_seeds():
    return {"seeds": DEMO_SEEDS}


@app.post("/api/investigations")
async def start(req: StartReq):
    if req.mode == "demo":
        net = FixtureNet.load(str(FIXTURE), latency=0.18 * req.speed)
    else:
        net = LiveNet()
    inv = Investigation(req.url.strip(), net, max_depth=req.depth, max_nodes=req.max_nodes, mode=req.mode)
    INVESTIGATIONS[inv.id] = inv
    asyncio.create_task(inv.run())
    return {"id": inv.id, "seed": inv.seed}


def _get(iid: str) -> Investigation:
    inv = INVESTIGATIONS.get(iid)
    if not inv:
        raise HTTPException(404, "investigation not found")
    return inv


@app.get("/api/investigations/{iid}")
def get_inv(iid: str):
    inv = _get(iid)
    return {"id": inv.id, "status": inv.status, "seed": inv.seed, "mode": inv.mode,
            "graph": inv.graph.to_dict(), "report": inv.report}


@app.get("/api/investigations/{iid}/stream")
async def stream(iid: str):
    """Server-Sent Events. Replays history first, so late subscribers / reconnects get everything."""
    inv = _get(iid)

    async def gen():
        i = 0
        while True:
            log = inv.graph.log
            while i < len(log):
                ev = log[i]
                i += 1
                yield f"event: {ev['kind']}\ndata: {json.dumps(ev, default=str)}\n\n"
                if ev["kind"] == "done":
                    return
            inv.changed.clear()
            try:
                await asyncio.wait_for(inv.changed.wait(), timeout=15)
            except asyncio.TimeoutError:
                yield ": keep-alive\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/investigations/{iid}/case", response_class=HTMLResponse)
async def case_html(iid: str):
    inv = _get(iid)
    if not inv.report:
        raise HTTPException(409, "investigation still running")
    return HTMLResponse(await render_case(inv))


@app.get("/api/investigations/{iid}/bundle.zip")
async def case_bundle(iid: str):
    inv = _get(iid)
    if not inv.report:
        raise HTTPException(409, "investigation still running")
    data = await bundle(inv)
    return Response(data, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="scamgraph-case-{inv.id}.zip"'})


# --- frontend (built React app) -------------------------------------------------
if DIST.exists():
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        f = DIST / path
        return FileResponse(f if path and f.is_file() else DIST / "index.html")
