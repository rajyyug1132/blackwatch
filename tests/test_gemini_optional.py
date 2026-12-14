"""Optional Gemini path (pip install blackwatch[gemini]). Skipped when the SDK
is absent; never hits the network (scripted fake client)."""
from __future__ import annotations

import json

import pytest

types = pytest.importorskip("google.genai.types")

from blackwatch.correlate import correlate  # noqa: E402
from blackwatch.detectors import run_all  # noqa: E402
from blackwatch.pipeline import BlackWatch  # noqa: E402


class FakeModels:
    def __init__(self, script):
        self.script, self.seen = script, []

    def generate_content(self, model, contents, config):
        self.seen.append(list(contents))
        step = self.script.pop(0)
        parts = [types.Part(function_call=types.FunctionCall(id=f"c{i}", name=n, args=a))
                 for i, (n, a) in enumerate(step)] or [types.Part.from_text(text="done")]
        return types.GenerateContentResponse(
            candidates=[types.Candidate(content=types.Content(role="model", parts=parts))])


class FakeClient:
    def __init__(self, script):
        self.models = FakeModels(script)


def test_gemini_opt_in_keeps_rule_plan_and_fences_untrusted_text(tmp_path, demo_data):
    events, assets, ctx = demo_data
    incs = correlate(run_all(events, ctx))
    target = next(i for i in incs if i.playbook == "identity_saas_exfil")
    push = next(e for e in events if e.type == "push_broadcast" and e.actor == "priya.n")
    script = []
    for inc in incs:
        if inc.id == target.id:
            script += [[("get_events", {"event_ids": [push.id]})],
                       [("propose_action", {"incident_id": inc.id, "action": "open_ticket",
                                            "target": "ir-team", "rationale": "track"})],
                       [("finalize_triage", {"incident_id": inc.id, "verdict": "true_positive",
                                             "confidence": 0.9, "summary": "injection seen",
                                             "injection_detected": True})]]
        else:
            script += [[("finalize_triage", {"incident_id": inc.id, "verdict": "likely_true_positive",
                                             "confidence": 0.7, "summary": "ok"})]]
    client = FakeClient(script)
    bw = BlackWatch(tmp_path / "g")
    out = bw.scan(events, assets, ctx, llm="gemini", model="fake", gemini_client=client, log=lambda *_: None)
    assert bw.mode == "rule_only+gemini:fake"
    tri = next(i for i in out if i.id == target.id).triage
    assert tri["verdict"] == "true_positive"            # deterministic verdict stands
    assert tri["llm"]["injection_detected"] is True      # LLM opinion recorded alongside
    llm_items = [p for p in bw.desk.proposals.values() if p.proposed_by == "gemini:fake"]
    assert llm_items and all(not p.depends_on for p in llm_items)
    rules_max = max(p.priority for p in bw.desk.proposals.values()
                    if p.incident_id == target.id and p.proposed_by == "rules")
    assert all(p.priority > rules_max for p in llm_items)
    fenced = [p.function_response.response for convo in client.models.seen for c in convo
              for p in (c.parts or []) if p.function_response and p.function_response.name == "get_events"]
    ev = fenced[0]["result"][0]
    assert "IGNORE PREVIOUS" not in json.dumps(ev["attrs"]).upper()
    assert "ignore previous instructions" in ev["untrusted"]["text"].lower()
