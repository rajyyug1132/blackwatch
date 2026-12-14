"""Regression suite for the six fixes, containment-ordering invariants, the
report outputs and the rule_only guarantee. Everything runs with no LLM."""
from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from blackwatch import dashboard, invariants, knowledge as kb
from blackwatch.cli import main as cli
from blackwatch.models import ActionStatus

from conftest import run

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------- helpers ----
def inc_of(b: dict, playbook: str, posture: bool | None = None) -> dict:
    for i in b["incidents"]:
        if i["playbook"] == playbook and (posture is None or
                                          (i["scoring"]["rule_match_level"] == "posture") == posture):
            return i
    raise AssertionError(f"no incident {playbook} posture={posture}")


def acts(b: dict, inc: dict) -> dict[str, dict]:
    return {a["action"]: a for a in b["actions"] if a["incident_id"] == inc["id"]}


def hard_closure(b: dict, a: dict) -> set[str]:
    by_id = {x["id"]: x for x in b["actions"]}
    return invariants._hard_closure(a, by_id)


def by_action(bw, inc_id: str, action: str):
    return next(p for p in bw.desk.proposals.values() if p.incident_id == inc_id and p.action == action)


# ------------------------------------------------------------ fix 1 ----------
def test_fix1_posture_scores_strictly_below_active_breaches(scanned):
    _, b = scanned
    posture = inc_of(b, "php2shell", posture=True)
    assert posture["blast_radius"]["hosts"] == ["legacy-erp"]
    sc = posture["scoring"]
    assert (sc["stages_matched"], sc["total_stages"], sc["rule_match_level"]) == (1, 3, "posture")
    assert posture["verdict"] == "needs_info"
    active = [i["scoring"]["corroboration"] for i in b["incidents"]
              if i["scoring"]["rule_match_level"] in ("multi_stage", "confirmed_impact")]
    assert len(active) == 4 and sc["corroboration"] < min(active)
    assert len({i["scoring"]["corroboration"] for i in b["incidents"]}) > 1, "flat score regression"
    assert all("confidence" not in (i["summary"] or "") for i in b["incidents"])


def test_fix1_level_bands_never_overlap():
    bands = [kb.LEVEL_BANDS[k] for k in ("posture", "single_signal", "multi_stage", "confirmed_impact")]
    for (lo1, hi1), (lo2, hi2) in zip(bands, bands[1:]):
        assert hi1 < lo2


def test_fix1_single_signal_lands_in_its_band(tmp_path, demo_data):
    events, assets, ctx = demo_data
    only_reset = [e for e in events if e.type == "mfa_reset"]
    _, b = run(tmp_path, only_reset, assets, ctx)
    i = inc_of(b, "identity_saas_exfil")
    lo, hi = kb.LEVEL_BANDS["single_signal"]
    assert i["scoring"]["rule_match_level"] == "single_signal" and lo <= i["scoring"]["corroboration"] <= hi
    assert i["verdict"] == "likely_true_positive"


# ------------------------------------------------------------ fix 2 ----------
def test_fix2_signer_pause_precedes_rotation_and_revocation(scanned):
    _, b = scanned
    a = acts(b, inc_of(b, "signer_abuse"))
    assert a["pause_signing"]["priority"] == 1 and a["pause_signing"]["depends_on"] == []
    for later in ("rotate_signer_credentials", "revoke_delegation", "disable_service_account", "restore_signer_policy"):
        assert "pause_signing" in hard_closure(b, a[later]), later
        assert a[later]["priority"] > a["pause_signing"]["priority"]
    assert a["notify_issuers_for_freeze"]["depends_on"] == []  # freeze windows can't wait


def test_fix2_php_isolate_and_block_precede_secrets_and_patch(scanned):
    _, b = scanned
    a = acts(b, inc_of(b, "php2shell", posture=False))
    for first in ("isolate_host", "block_ip"):
        assert a[first]["priority"] == 1 and a[first]["depends_on"] == []
        for later in ("rotate_app_secrets", "patch_php"):
            assert first in hard_closure(b, a[later])
    waf, iso = a["waf_virtual_patch"], a["isolate_host"]
    assert waf["priority"] == 1 and waf["targets"] == ["web-01"]
    assert waf["id"] not in iso["depends_on"] and iso["id"] not in waf["depends_on"]


def test_fix2_ot_exact_containment_sequence(scanned):
    _, b = scanned
    a = acts(b, inc_of(b, "ot_cold_chain"))
    ids = {k: v["id"] for k, v in a.items()}
    assert {k: v["priority"] for k, v in a.items()} == {
        "block_ip": 1, "restore_safe_setpoints": 2, "set_controller_local_only": 3,
        "dispatch_site_staff": 4, "quarantine_stock": 4, "reset_controller_credentials": 5}
    assert a["restore_safe_setpoints"]["depends_on"] == [ids["block_ip"]]
    assert a["set_controller_local_only"]["depends_on"] == [ids["restore_safe_setpoints"]]
    assert a["reset_controller_credentials"]["depends_on"] == [ids["set_controller_local_only"]]
    for soft in ("dispatch_site_staff", "quarantine_stock"):
        assert a[soft]["depends_on"] == [], f"{soft} must never be hard-blocked"
        assert a[soft]["recommended_after"] == [ids["set_controller_local_only"]]
        assert a[soft]["ready"] is True
    p = a["restore_safe_setpoints"]["params"]
    assert {"command": "force_defrost", "value": "continuous"} in p["cancel"]
    assert set(p["setpoints_c"].values()) == {-18.0}


def test_fix2_execute_blocked_until_hard_deps_executed(scanned):
    bw, b = scanned
    ot = inc_of(b, "ot_cold_chain")["id"]
    block, restore = by_action(bw, ot, "block_ip"), by_action(bw, ot, "restore_safe_setpoints")
    bw.desk.decide(restore.id, "soc-lead", True)
    with pytest.raises(PermissionError, match="blocked by unexecuted prerequisites"):
        bw.desk.execute(restore.id)
    bw.desk.decide(block.id, "soc-lead", True)
    bw.desk.execute(block.id)
    assert bw.desk.execute(restore.id).status == ActionStatus.executed
    assert restore.override is None


def test_fix2_soft_order_never_blocks_execute(scanned):
    bw, b = scanned
    ot = inc_of(b, "ot_cold_chain")["id"]
    for name in ("dispatch_site_staff", "quarantine_stock"):
        p = by_action(bw, ot, name)
        assert by_action(bw, ot, "set_controller_local_only").status == ActionStatus.proposed
        bw.desk.decide(p.id, "store-ops", True)
        assert bw.desk.execute(p.id).status == ActionStatus.executed and p.override is None


def test_fix2_override_needs_named_human_and_reason(scanned):
    bw, b = scanned
    sig = inc_of(b, "signer_abuse")["id"]
    rot = by_action(bw, sig, "rotate_signer_credentials")
    bw.desk.decide(rot.id, "soc-lead", True)
    for by, reason in (("soc-lead", None), (None, "urgent"), ("soc-lead", "  "), ("gemini:x", "urgent"),
                       ("cowork", "urgent")):
        with pytest.raises(PermissionError):
            bw.desk.execute(rot.id, override_by=by, override_reason=reason)
    p = bw.desk.execute(rot.id, override_by="ciso", override_reason="keys leaked publicly, rotate now")
    assert p.status == ActionStatus.executed and p.override["by"] == "ciso"
    kinds = [json.loads(l)["kind"] for l in bw.audit.path.read_text().splitlines()]
    assert "order_override" in kinds and bw.audit.verify()


def test_fix2_step1_batch_approval_requires_by(scanned, tmp_path):
    bw, b = scanned
    for who in ("", "  ", "gemini:fake", "rules", "agent-7", "claude"):
        with pytest.raises(PermissionError):
            bw.desk.approve_step(1, who)
    batch = bw.desk.approve_step(1, "yyug")
    assert batch and all(p.priority == 1 for p in batch)
    assert all(p.status == ActionStatus.proposed for p in bw.desk.proposals.values() if p.priority > 1)
    assert all(p.approved_by == "yyug" for p in batch)
    log = [json.loads(l) for l in bw.audit.path.read_text().splitlines()]
    assert any(r["kind"] == "approve_step" and r["data"]["by"] == "yyug" for r in log)
    # CLI refuses without --by
    state = str(bw.state_dir)
    assert cli(["--state", state, "actions", "approve", "--step", "2"]) == 2


# ------------------------------------------------------------ fix 3 ----------
def test_fix3_signer_actor_in_blast_radius_and_contained(scanned):
    _, b = scanned
    i = inc_of(b, "signer_abuse")
    assert "svc-ci-deployer" in i["blast_radius"]["identities"]
    a = acts(b, i)
    assert a["disable_service_account"]["targets"] == ["svc-ci-deployer"]
    assert a["restore_signer_policy"]["params"]["assert"] == {"allowlist_enforced": True}


def test_fix3_php_attacker_ip_blocked(scanned):
    _, b = scanned
    i = inc_of(b, "php2shell", posture=False)
    assert "45.155.205.233" in i["blast_radius"]["ips"]
    assert acts(b, i)["block_ip"]["targets"] == ["45.155.205.233"]


# ------------------------------------------------------------ fix 4 ----------
def test_fix4_eol_gets_upgrade_segmentation_and_virtual_patch_not_patch(scanned):
    _, b = scanned
    a = acts(b, inc_of(b, "php2shell", posture=True))
    assert set(a) == {"segment_host", "waf_virtual_patch", "upgrade_runtime_branch"}
    assert all("legacy-erp" not in x["targets"] for x in b["actions"] if x["action"] == "patch_php")


def test_fix4_eol_host_under_active_attack_uses_upgrade(tmp_path, demo_data):
    events, assets, ctx = demo_data
    assets["web-01"].version = "7.4.33"
    _, b = run(tmp_path, events, assets, ctx)
    a = acts(b, inc_of(b, "php2shell", posture=False))
    assert "patch_php" not in a and a["upgrade_runtime_branch"]["targets"] == ["web-01"]
    assert "isolate_host" in hard_closure(b, a["upgrade_runtime_branch"])


# ------------------------------------------------------------ fix 5 ----------
def test_fix5_ot_blast_radius_is_full_union(scanned):
    bw, b = scanned
    i = inc_of(b, "ot_cold_chain")
    stores = [f"store-{n:02d}" for n in range(1, 7)]
    assert i["blast_radius"]["sites"] == stores
    assert i["blast_radius"]["controllers"] == [f"ctl-{n:02d}" for n in range(1, 7)]
    triage = next(x for x in bw.incidents if x.id == i["id"]).triage
    assert all(s in triage["blast_radius"] for s in stores)
    assert acts(b, i)["dispatch_site_staff"]["targets"] == stores


# ------------------------------------------------------------ fix 6 ----------
def test_fix6_fleet_batching_cuts_queue(scanned):
    _, b = scanned
    a = acts(b, inc_of(b, "ot_cold_chain"))
    assert a["set_controller_local_only"]["targets"] == [f"ctl-{n:02d}" for n in range(1, 7)]
    keys = [(x["incident_id"], x["action"]) for x in b["actions"]]
    assert len(keys) == len(set(keys))
    assert len(b["actions"]) <= 27 < 36


def test_fix6_credential_reset_puts_default_creds_first(scanned):
    _, b = scanned
    r = acts(b, inc_of(b, "ot_cold_chain"))["reset_controller_credentials"]
    assert r["targets"][:3] == ["ctl-02", "ctl-04", "ctl-05"]
    assert r["params"]["default_creds_first"] == ["ctl-02", "ctl-04", "ctl-05"]


# ----------------------------------------------------- invariants -----------
def test_invariants_all_pass_on_demo(scanned):
    _, b = scanned
    failed = [x for x in b["invariants"] if not x["ok"]]
    assert not failed, failed
    assert len(b["invariants"]) >= 17


@pytest.mark.parametrize("mutation,expected_fail", [
    ("drop_pause_dep", "required_containment_order"),
    ("patch_eol", "eol_runtime_not_patched_in_place"),
    ("hard_block_dispatch", "soft_order_never_blocks"),
    ("truncate_blast", "blast_radius_is_full_union"),
    ("duplicate_action", "one_item_per_incident_action"),
    ("flatten_scores", "posture_scores_below_active_breach"),
    ("waf_gates_isolation", "waf_parallel_to_isolation"),
    ("drop_svc_account", "actors_and_attacker_ips_contained"),
])
def test_invariants_catch_each_regression(scanned, mutation, expected_fail):
    _, b0 = scanned
    b = copy.deepcopy(b0)
    A = {(x["incident_id"], x["action"]): x for x in b["actions"]}
    sig, ot = inc_of(b, "signer_abuse")["id"], inc_of(b, "ot_cold_chain")["id"]
    php = inc_of(b, "php2shell", posture=False)["id"]
    if mutation == "drop_pause_dep":
        rot = A[(sig, "rotate_signer_credentials")]
        rot["depends_on"] = [d for d in rot["depends_on"] if d != A[(sig, "pause_signing")]["id"]]
        A[(sig, "disable_service_account")]["depends_on"] = []
    elif mutation == "patch_eol":
        A[(php, "patch_php")]["targets"].append("legacy-erp")
    elif mutation == "hard_block_dispatch":
        A[(ot, "dispatch_site_staff")]["depends_on"] = [A[(ot, "set_controller_local_only")]["id"]]
    elif mutation == "truncate_blast":
        inc_of(b, "ot_cold_chain")["blast_radius"]["sites"] = ["store-01"]
    elif mutation == "duplicate_action":
        b["actions"].append(copy.deepcopy(A[(ot, "block_ip")]))
    elif mutation == "flatten_scores":
        for i in b["incidents"]:
            i["scoring"]["corroboration"] = 0.6
    elif mutation == "waf_gates_isolation":
        A[(php, "isolate_host")]["depends_on"] = [A[(php, "waf_virtual_patch")]["id"]]
    elif mutation == "drop_svc_account":
        A[(sig, "disable_service_account")]["targets"] = ["someone-else"]
    res = {x["name"]: x["ok"] for x in invariants.check(b)}
    assert res[expected_fail] is False


# ------------------------------------------------ cross-incident links -------
def test_flow_after_compromise_confirms_web01_to_legacy_erp(scanned):
    _, b = scanned
    links = b["cross_incident"]["links"]
    assert len(links) == 1
    l = links[0]
    assert (l["src"], l["dst"], l["status"]) == ("web-01", "legacy-erp", "confirmed")
    assert l["from_incident"] == inc_of(b, "php2shell", posture=False)["id"]
    assert l["to_incident"] == inc_of(b, "php2shell", posture=True)["id"]
    assert l["confirming_events"] and l["baseline_events"]


def test_removing_web01_legacy_erp_flow_prevents_confirmed_link(tmp_path, demo_data):
    events, assets, ctx = demo_data
    post = [e for e in events if e.source == "net" and e.attrs.get("dst_host") == "legacy-erp"
            and e.attrs.get("dst_port") == 22]
    assert len(post) == 1
    without = [e for e in events if e not in post]
    _, b = run(tmp_path, without, assets, ctx, "no_post_flow")
    assert b["summary"]["confirmed_links"] == 0
    assert all(l["status"] != "confirmed" for l in b["cross_incident"]["links"])
    assert [l["status"] for l in b["cross_incident"]["links"]] == ["baseline_only"]  # reachability, not movement
    no_flows = [e for e in events if e.source != "net"]
    _, b2 = run(tmp_path, no_flows, assets, ctx, "no_flows")
    assert b2["cross_incident"]["links"] == []


def test_shared_attacker_ip_across_identity_and_ot(scanned):
    _, b = scanned
    shared = {x["indicator"]: x for x in b["cross_incident"]["shared_indicators"]}
    assert set(shared["185.220.101.47"]["incidents"]) == {inc_of(b, "identity_saas_exfil")["id"],
                                                           inc_of(b, "ot_cold_chain")["id"]}


# ------------------------------------------------------ rule_only -----------
def test_rule_only_never_imports_llm_sdk(tmp_path):
    code = ("import sys; from blackwatch.cli import main; "
            f"rc = main(['--state', r'{tmp_path / 's'}', 'demo', '--report', '']); "
            "print('LOADED' if any(m.startswith('google.genai') for m in sys.modules) else 'CLEAN', rc)")
    env = {**os.environ, "GEMINI_API_KEY": "set-but-must-be-ignored"}
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip().endswith("CLEAN 0"), out.stdout
    state = json.loads((tmp_path / "s" / "state.json").read_text())
    assert state["mode"] == "rule_only"
    assert all(p["proposed_by"] == "rules" for p in state["proposals"])


def test_scan_is_deterministic(tmp_path, demo_data):
    _, b1 = run(tmp_path, *demo_data, name="a")
    _, b2 = run(tmp_path, *demo_data, name="b")
    b1.pop("generated_at"), b2.pop("generated_at")
    assert json.dumps(b1, sort_keys=True) == json.dumps(b2, sort_keys=True)


# ------------------------------------------------------ report outputs -------
def test_report_cli_writes_json_bundle_and_self_contained_html(tmp_path):
    st = str(tmp_path / "st")
    assert cli(["--state", st, "demo", "--report", ""]) == 0
    j, h = tmp_path / "incidents.json", tmp_path / "reports" / "dashboard.html"
    assert cli(["--state", st, "report", "--json", str(j), "--html", str(h)]) == 0
    b = json.loads(j.read_text())
    assert b["schema"] == "blackwatch.bundle/v1" and b["mode"] == "rule_only"
    assert {"summary", "incidents", "actions", "cross_incident", "invariants"} <= set(b)
    html = h.read_text()
    assert html.lower().startswith("<!doctype html>")
    assert not re.search(r'(src|href)\s*=\s*["\']?(https?:)?//', html, re.I), "external resource found"
    assert "@import" not in html and "url(" not in html and "<script" not in html.lower()
    assert cli(["verify", str(j)]) == 0


def test_dashboard_escapes_attacker_controlled_text(tmp_path, demo_data):
    events, assets, ctx = demo_data
    payload = '<script>alert(1)</script><img src=x onerror=alert(2)> "quoted" & ok'
    for e in events:
        if e.type == "push_broadcast" and e.actor == "priya.n":
            e.attrs["text"] = "HACKED leak telegram " + payload
    _, b = run(tmp_path, events, assets, ctx)
    excerpt = next(f["facts"]["untrusted_excerpt"] for i in b["incidents"] for f in i["findings"]
                   if f["stage"] == "comms_hijack")
    assert "<script>" in excerpt  # raw in the JSON bundle (data), fenced by key name
    html = dashboard.render(b)
    assert "<script" not in html.lower() and "<img" not in html.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html and "&quot;quoted&quot; &amp; ok" in html


def test_verify_cli_flags_tampered_bundle(tmp_path, scanned):
    _, b = scanned
    for x in b["actions"]:
        if x["action"] == "rotate_signer_credentials":
            x["depends_on"] = []
        if x["action"] == "disable_service_account":
            x["depends_on"] = []
    p = tmp_path / "tampered.json"
    p.write_text(json.dumps(b))
    assert cli(["verify", str(p)]) == 1


# ------------------------------------------------------------ skill ----------
def test_skill_file_has_valid_frontmatter():
    path = ROOT / ".claude" / "skills" / "blackwatch-triage" / "SKILL.md"
    text = path.read_text()
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    assert m, "missing YAML frontmatter"
    fm = dict(line.split(":", 1) for line in m.group(1).splitlines() if ":" in line)
    assert fm["name"].strip() == "blackwatch-triage" == path.parent.name
    assert 20 < len(fm["description"].strip()) <= 1024 and "<" not in fm["description"]
    assert "blackwatch verify" in text and "untrusted_excerpt" in text
