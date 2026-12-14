"""Core behaviour: detection, benign look-alikes, desk gate, audit chain, API."""
from __future__ import annotations

import json

import pytest

from blackwatch.actions import AuditLog, ResponseDesk
from blackwatch.detectors import run_all
from blackwatch.detectors.php2shell import php_status


def stages(findings):
    return {f.stage for f in findings}


def test_php_version_logic():
    assert php_status("8.3.30")[0] == "vulnerable"
    assert php_status("8.3.36")[0] == "patched"
    assert php_status("8.4.27")[0] == "patched"
    assert php_status("8.5.11")[0] == "vulnerable"
    assert php_status("8.2.35")[0] == "patched"
    assert php_status("7.4.33")[0] == "eol"
    assert "backport" in php_status("8.1.34-plesk")[1]


def test_all_four_chains_detected(demo_data):
    events, assets, ctx = demo_data
    s = stages(run_all(events, ctx))
    for expected in ["account_takeover_setup", "anomalous_login", "bulk_exfil", "comms_hijack",
                     "fleet_coordination", "temp_excursion", "patch_gap", "webshell_execution",
                     "delegation", "drain_burst", "policy_tamper"]:
        assert expected in s, expected


def test_benign_lookalikes_not_flagged(demo_data):
    events, assets, ctx = demo_data
    blob = json.dumps([f.model_dump(mode="json") for f in run_all(events, ctx)])
    for benign in ["ctl-07", "store-08", "crm-campaigns", "web-02", "pol-daily-limit"]:
        assert benign not in blob, benign


def test_pipeline_rule_mode(scanned):
    bw, b = scanned
    assert sum(i["severity"] == "critical" for i in b["incidents"]) == 4
    names = {p.action for p in bw.desk.proposals.values()}
    assert {"pause_signing", "isolate_host", "lock_comms_channel", "set_controller_local_only"} <= names
    assert all(p.status.value == "proposed" for p in bw.desk.proposals.values())


def test_approval_gate_and_audit_chain(tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl")
    desk = ResponseDesk(audit)
    p = desk.propose("inc_x", "pause_signing", ["hot-signer"], "drain", "rules")
    with pytest.raises(PermissionError):
        desk.execute(p.id)                      # not approved
    with pytest.raises(PermissionError):
        desk.decide(p.id, "gemini:test", True)  # agents cannot self-approve
    desk.decide(p.id, "yyug", True)
    assert desk.execute(p.id).status.value == "executed"
    assert audit.verify()
    lines = audit.path.read_text().splitlines()
    tampered = json.loads(lines[1]); tampered["data"]["by"] = "someone-else"
    lines[1] = json.dumps(tampered)
    audit.path.write_text("\n".join(lines) + "\n")
    assert not audit.verify()


def test_unknown_action_rejected(tmp_path):
    desk = ResponseDesk(AuditLog(tmp_path / "a.jsonl"))
    assert isinstance(desk.propose("i", "rm_rf_everything", ["x"], "y", "rules"), str)


def test_rescan_keeps_decisions_on_identical_items(tmp_path, demo_data):
    from blackwatch.pipeline import BlackWatch
    events, assets, ctx = demo_data
    bw = BlackWatch(tmp_path / "s")
    bw.scan(events, assets, ctx, log=lambda *_: None)
    pid = next(p.id for p in bw.desk.proposals.values() if p.action == "pause_signing")
    bw.desk.decide(pid, "yyug", True)
    bw.scan(events, assets, ctx, log=lambda *_: None)
    assert bw.desk.proposals[pid].status.value == "approved"


def test_api_flow(tmp_path, demo_data):
    from fastapi.testclient import TestClient
    from blackwatch.api import create_app
    from blackwatch.pipeline import BlackWatch
    events, assets, ctx = demo_data
    c = TestClient(create_app(BlackWatch(tmp_path / "api")))
    r = c.post("/scan", json={"events": [e.model_dump(mode="json") for e in events],
                              "assets": [a.model_dump() for a in assets.values()],
                              "policy": {"bms_sources": ["10.20.0.5"],
                                         "signer_allowlist": sorted(ctx.signer_allowlist)}})
    assert r.status_code == 200 and r.json()["mode"] == "rule_only" and len(r.json()["incidents"]) >= 4
    acts = c.get("/actions").json()
    pause = next(a["id"] for a in acts if a["action"] == "pause_signing")
    rotate = next(a["id"] for a in acts if a["action"] == "rotate_signer_credentials")
    assert c.post(f"/actions/{pause}/execute").status_code == 403
    assert c.post("/actions/approve-step/1", headers={"x-approver": "agent"}).status_code == 403
    assert pause in c.post("/actions/approve-step/1", headers={"x-approver": "soc-lead"}).json()
    assert c.post(f"/actions/{pause}/execute").json()["status"] == "executed"
    assert c.post(f"/actions/{rotate}/approve", headers={"x-approver": "soc-lead"}).status_code == 200
    assert c.post(f"/actions/{rotate}/execute").status_code == 403  # disable_service_account not executed
    assert "<!doctype html>" in c.get("/dashboard").text.lower()
    assert c.get("/health").json()["audit_chain_ok"]
