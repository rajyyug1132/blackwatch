"""FastAPI service so SIEM/SOAR pipelines can push events and humans can
approve actions from a dashboard or chat-ops bot. Rule-only by default."""
from __future__ import annotations

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from . import bundle as bundle_mod, dashboard, report as report_mod
from .models import Asset, Event
from .pipeline import BlackWatch, policy_to_context


class ScanRequest(BaseModel):
    events: list[Event]
    assets: list[Asset]
    policy: dict = {}
    llm: str = "none"


def create_app(bw: BlackWatch | None = None) -> FastAPI:
    bw = bw or BlackWatch()
    app = FastAPI(title="BlackWatch", version="0.2.0",
                  description="Black October defense: deterministic detect, plan, human-approve.")

    @app.get("/health")
    def health():
        return {"ok": True, "mode": bw.mode, "audit_chain_ok": bw.audit.verify()}

    @app.post("/scan")
    def scan(req: ScanRequest):
        assets = {a.id: a for a in req.assets}
        bw.scan(req.events, assets, policy_to_context(req.policy, assets), llm=req.llm, log=lambda *_: None)
        return bundle_mod.build(bw)

    @app.get("/bundle")
    def bundle():
        return bundle_mod.build(bw)

    @app.get("/dashboard", response_class=HTMLResponse)
    def dash():
        return dashboard.render(bundle_mod.build(bw))

    @app.get("/report", response_class=PlainTextResponse)
    def report():
        return report_mod.render(bundle_mod.build(bw))

    @app.get("/actions")
    def actions(ready: bool = False):
        items = bw.desk.ready() if ready else list(bw.desk.proposals.values())
        return [p.model_dump(mode="json") for p in items]

    @app.post("/actions/approve-step/{step}")
    def approve_step(step: int, x_approver: str = Header(default="")):
        try:
            batch = bw.desk.approve_step(step, x_approver)
        except PermissionError as exc:
            raise HTTPException(403, str(exc))
        bw.save()
        return [p.id for p in batch]

    @app.post("/actions/{pid}/{decision}")
    def decide(pid: str, decision: str, x_approver: str = Header(default=""),
               x_override_reason: str = Header(default="")):
        if decision not in {"approve", "reject", "execute"}:
            raise HTTPException(404)
        try:
            if decision == "execute":
                p = bw.desk.execute(pid, override_by=x_approver or None, override_reason=x_override_reason or None)
            else:
                p = bw.desk.decide(pid, x_approver, decision == "approve")
        except KeyError:
            raise HTTPException(404, "unknown action")
        except (PermissionError, ValueError) as exc:
            raise HTTPException(403, str(exc))
        bw.save()
        return p.model_dump(mode="json")

    return app
