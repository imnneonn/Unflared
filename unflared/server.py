"""Local dashboard server.

Binds to 127.0.0.1 only (override with --host deliberately). Streams scan
events to the browser over a single WebSocket and serves the static
dashboard.
"""
from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles

from .engine import run_batch, _Cancel, default_data_dir, ScanCancelled
from .candidates import parse_batch_text
from . import history as hist
from . import reports, scheduler, sources, triage

DASHBOARD_DIR = Path(__file__).resolve().parent / "dashboard"


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(scheduler.loop())
    yield
    task.cancel()


app = FastAPI(title="Unflared v2", lifespan=lifespan)
_state = {"cancel": None, "running": False}


@app.get("/")
async def index():
    return FileResponse(DASHBOARD_DIR / "index.html")


app.mount("/static", StaticFiles(directory=DASHBOARD_DIR), name="static")


@app.get("/api/shots/{name}")
async def shot(name: str):
    p = default_data_dir() / "shots" / name
    if not p.exists() or ".." in name or "/" in name:
        return PlainTextResponse("not found", status_code=404)
    return FileResponse(p, media_type="image/png")


@app.get("/api/history/{domain}")
async def get_history(domain: str):
    return hist.get(domain)


@app.get("/api/deep-support")
async def deep_support():
    from . import verify as vfy
    from . import shodan, otx
    return {"wkhtmltoimage": vfy.wkhtmltoimage_available(),
            "shodan_key": bool(shodan.get_key()),
            "otx_key": bool(otx.get_key()),
            "sources": sources.enabled_sources()}


@app.get("/api/scans")
async def scans():
    return hist.scan_index()


@app.get("/api/timeline/{domain}")
async def timeline(domain: str):
    return hist.timeline(domain)


@app.get("/api/report/{domain}")
async def report(domain: str, format: str = "html"):
    entry = hist.get(domain)
    if not entry:
        return PlainTextResponse("no scan history for this domain", status_code=404)
    summary = entry.get("summary") or {**entry, "domain": domain}
    if format == "md":
        return Response(reports.render_md(summary), media_type="text/markdown",
                        headers={"Content-Disposition":
                                 f'attachment; filename="unflared-{domain}.md"'})
    return HTMLResponse(reports.render_html(summary),
                        headers={"Content-Disposition":
                                 f'attachment; filename="unflared-{domain}.html"'})


@app.get("/api/triage/{domain}")
async def get_triage(domain: str):
    return triage.for_domain(domain)


@app.get("/api/rescore/{domain}")
async def rescore(domain: str):
    """Recompute score/verdict from stored findings with current triage applied
    (no history write) - lets the UI update instantly after a triage change."""
    from .score import score_domain
    entry = hist.get(domain)
    s = entry.get("summary") or entry
    fds = [dict(f) for f in s.get("findings") or []]
    n = triage.apply(domain, fds)
    return {**score_domain(fds, bool(s.get("wildcard"))), "suppressed_count": n}


@app.post("/api/triage/{domain}")
async def post_triage(domain: str, msg: dict):
    op = msg.get("op")
    try:
        if op == "mark":
            return triage.set_mark(domain, msg.get("key") or "",
                                   msg.get("state"), msg.get("note") or "")
        if op == "allow":
            return triage.set_allow(domain, msg.get("kind") or "ip",
                                    msg.get("value") or "",
                                    add=bool(msg.get("add", True)))
    except ValueError as e:
        return PlainTextResponse(str(e), status_code=400)
    return PlainTextResponse("unknown op", status_code=400)


@app.get("/api/schedules")
async def get_schedules():
    return scheduler.load()


@app.post("/api/schedules")
async def add_schedule(msg: dict):
    try:
        if msg.get("spec"):
            return scheduler.add(msg["spec"])
        s = scheduler.parse_spec(";".join(
            [f"name={msg.get('name') or ''}",
             f"domains={','.join(msg.get('domains') or [])}",
             f"{msg.get('mode') or 'every'}={msg.get('value') or '24h'}"]
            + (["deep"] if msg.get("deep") else [])
            + ([f"webhook={msg['webhook']}"] if msg.get("webhook") else [])))
        scheds = scheduler.load()
        scheds.append(s)
        scheduler._save(scheds)
        return s
    except ValueError as e:
        return PlainTextResponse(str(e), status_code=400)


@app.delete("/api/schedules/{sid}")
async def del_schedule(sid: str):
    return {"removed": scheduler.remove(sid)}


@app.post("/api/schedules/{sid}/run")
async def run_schedule(sid: str):
    s = scheduler.get(sid)
    if not s:
        return PlainTextResponse("no such schedule", status_code=404)
    asyncio.create_task(scheduler.run_schedule(s))
    return {"started": sid}


@app.get("/api/alerts")
async def get_alerts():
    return scheduler.alerts()


@app.websocket("/ws")
async def ws(ws: WebSocket):
    await ws.accept()
    my_cancel: _Cancel | None = None

    async def sender(q: asyncio.Queue):
        while True:
            msg = await q.get()
            if msg is None:
                break
            await ws.send_text(json.dumps(msg))

    queue: asyncio.Queue = asyncio.Queue()
    send_task = asyncio.create_task(sender(queue))

    try:
        while True:
            raw = await ws.receive_text()
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            op = msg.get("op")

            if op == "scan":
                if _state["running"]:
                    await queue.put({"type": "error", "message": "a scan is already running"})
                    continue
                deep = bool(msg.get("deep"))
                shodan_key = msg.get("shodan_key") or None
                otx_key = msg.get("otx_key") or None
                domains = [d.strip().lower() for d in (msg.get("domains") or [])
                           if d and d.strip()]
                if not domains:
                    await queue.put({"type": "error", "message": "no domains given"})
                    continue
                cancel = _Cancel()
                my_cancel = cancel
                _state["cancel"] = cancel
                _state["running"] = True

                async def run(domains=domains, deep=deep, cancel=cancel,
                              shodan_key=shodan_key, otx_key=otx_key):
                    try:
                        await run_batch(domains, deep=deep, shodan_key=shodan_key,
                                        otx_key=otx_key,
                                        on_event=queue.put_nowait, cancel=cancel)
                    except ScanCancelled:
                        await queue.put({"type": "cancelled"})
                    except Exception as e:
                        await queue.put({"type": "error", "message": f"{type(e).__name__}: {e}"})
                    finally:
                        _state["running"] = False
                        if _state["cancel"] is cancel:
                            _state["cancel"] = None
                        await queue.put({"type": "stream-end"})
                task = asyncio.create_task(run())

            elif op == "cancel":
                if _state["cancel"] and not _state["cancel"].cancelled:
                    _state["cancel"].cancel()
                    await queue.put({"type": "stage", "stage": "cancel",
                                     "message": "cancelling..."})

            elif op == "history":
                d = (msg.get("domain") or "").strip().lower()
                await queue.put({"type": "history", "domain": d,
                                 "data": hist.get(d)})
    except WebSocketDisconnect:
        pass
    finally:
        # only cancel a scan THIS connection started - a stale handler whose
        # disconnect surfaces late must never kill someone else's scan
        if my_cancel is not None and _state["cancel"] is my_cancel:
            my_cancel.cancel()
            _state["cancel"] = None
        send_task.cancel()


def serve(port: int = 8478, host: str = "127.0.0.1"):
    import faulthandler
    import signal
    import sys
    faulthandler.enable()
    try:
        faulthandler.register(signal.SIGUSR1, file=sys.stderr)
    except Exception:
        pass
    import uvicorn
    print(f"Unflared v2 dashboard on http://{host}:{port} (local only)", flush=True)
    uvicorn.run(app, host=host, port=port, log_level="warning")
