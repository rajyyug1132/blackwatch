"""End-to-end pipeline: ingest -> detect -> correlate -> score -> blast radius
-> containment plan -> cross-incident evidence. Deterministic by default."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from . import blast, linking, planner, scoring
from .actions import AuditLog, ResponseDesk
from .agent import DEFAULT_MODEL, ToolBox, rule_triage
from .correlate import correlate
from .detectors import Context, run_all
from .models import ActionProposal, Asset, Event, Incident


def load_events(path: str | Path) -> list[Event]:
    return [Event.model_validate_json(line) for line in Path(path).read_text().splitlines() if line.strip()]


def load_assets(path: str | Path) -> dict[str, Asset]:
    return {a["id"]: Asset.model_validate(a) for a in json.loads(Path(path).read_text())}


def policy_to_context(p: dict, assets: dict[str, Asset]) -> Context:
    ctx = Context(assets=assets)
    ctx.comms_broadcasters = set(p.get("comms_broadcasters", ctx.comms_broadcasters))
    ctx.bms_sources = set(p.get("bms_sources", []))
    ctx.signer_allowlist = set(p.get("signer_allowlist", []))
    ctx.delegate_allowlist = set(p.get("delegate_allowlist", []))
    ctx.change_windows = [(datetime.fromisoformat(a), datetime.fromisoformat(b))
                          for a, b in p.get("change_windows", [])]
    ctx.safe_setpoints = {k: float(v) for k, v in p.get("safe_setpoints_c", {}).items()}
    return ctx


def load_policy(path: str | Path | None, assets: dict[str, Asset]) -> Context:
    p = json.loads(Path(path).read_text()) if path and Path(path).exists() else {}
    return policy_to_context(p, assets)


class BlackWatch:
    def __init__(self, state_dir: str | Path = ".blackwatch"):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.audit = AuditLog(self.state_dir / "audit.jsonl")
        self.desk = ResponseDesk(self.audit)
        self.incidents: list[Incident] = []
        self.cross: dict = {"shared_indicators": [], "links": []}
        self.mode = "rule_only"
        self._load()

    # -- persistence --------------------------------------------------------
    def _load(self):
        f = self.state_dir / "state.json"
        if f.exists():
            s = json.loads(f.read_text())
            self.incidents = [Incident.model_validate(i) for i in s.get("incidents", [])]
            self.desk.proposals = {p["id"]: ActionProposal.model_validate(p) for p in s.get("proposals", [])}
            self.cross = s.get("cross_incident", self.cross)
            self.mode = s.get("mode", self.mode)

    def save(self):
        (self.state_dir / "state.json").write_text(json.dumps({
            "mode": self.mode,
            "incidents": [i.model_dump(mode="json") for i in self.incidents],
            "proposals": [p.model_dump(mode="json") for p in self.desk.proposals.values()],
            "cross_incident": self.cross,
        }, indent=2))

    # -- run -----------------------------------------------------------------
    def scan(self, events: list[Event], assets: dict[str, Asset], ctx: Context,
             llm: str = "none", model: str = DEFAULT_MODEL, log=print, gemini_client=None) -> list[Incident]:
        findings = run_all(events, ctx)
        incidents = correlate(findings)
        for inc in incidents:
            inc.blast_radius = blast.radius(inc, assets)
            inc.scoring = scoring.score(inc)
        self.audit.write("scan", {"events": len(events), "findings": len(findings),
                                  "incidents": len(incidents), "llm": llm})
        log(f"  {len(events)} events -> {len(findings)} findings -> {len(incidents)} incidents")

        # Rebuild the queue; keep decisions already taken on identical (incident, action) items.
        previous = self.desk.proposals
        self.desk.proposals = {}
        for inc in incidents:
            planner.apply(inc, ctx, assets, self.desk, "rules")
        for pid, p in self.desk.proposals.items():
            old = previous.get(pid)
            if old and old.status.value != "proposed":
                p.status, p.approved_by, p.result, p.override = old.status, old.approved_by, old.result, old.override

        self.mode = "rule_only"
        gem = None
        if llm == "gemini":
            try:
                from .agent import GeminiTriage
                gem = GeminiTriage(model=model, client=gemini_client)
                self.mode = f"rule_only+gemini:{model}"
                log(f"  triage: rules + Gemini ({model}), opt-in")
            except Exception as exc:
                log(f"  Gemini unavailable ({exc}); staying rule_only")
        else:
            log("  triage: rule_only (deterministic, no LLM calls)")

        tools = ToolBox(incidents, events, assets, self.desk, f"gemini:{model}") if gem else None
        for inc in incidents:
            verdict = rule_triage(inc)
            if gem:
                try:
                    verdict["llm"] = gem.triage(inc, tools, log=log)
                except Exception as exc:
                    log(f"  [{inc.id}] LLM error {exc}; rule verdict stands")
            inc.triage = verdict
            inc.status = "triaged"
            self.audit.write("triage", {"incident": inc.id, "verdict": verdict["verdict"],
                                        "corroboration": verdict["corroboration"]})

        self.incidents = incidents
        self.cross = {"shared_indicators": linking.shared_indicators(incidents),
                      "links": linking.links(incidents, events)}
        self.save()
        return incidents
