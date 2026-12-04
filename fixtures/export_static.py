"""Records demo investigations (events + final snapshot + case file) for the static hosted build."""
import asyncio, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app.net import FixtureNet
from app.engine import Investigation
from app.casefile import render_case

SEEDS = ["https://bit.ly/sbi-kyc-24", "https://hdfc-reward-points.top/", "https://pmkisan-refund-status.xyz/"]
FIX = os.path.join(os.path.dirname(__file__), "demo_world.json")

async def one(seed):
    inv = Investigation(seed, FixtureNet.load(FIX, latency=0.45), mode="demo")
    await inv.run()
    t0 = inv.graph.log[0]["t"]
    events = [{**e, "t": round(e["t"] - t0, 3)} for e in inv.graph.log]
    case = (await render_case(inv)).replace('<button onclick="window.print()">Save as PDF</button>', "")
    return seed, {"id": inv.id, "events": events, "snapshot": {"graph": inv.graph.to_dict(), "report": inv.report}, "case": case}

async def main():
    out = dict(await asyncio.gather(*[one(s) for s in SEEDS]))
    path = os.path.join(os.path.dirname(__file__), "..", "frontend", "src", "replay.json")
    with open(path, "w") as f:
        json.dump(out, f, default=str, separators=(",", ":"))
    print("wrote", path, os.path.getsize(path) // 1024, "KB")
asyncio.run(main())
