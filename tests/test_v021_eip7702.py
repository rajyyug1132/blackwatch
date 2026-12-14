"""v0.2.1: EIP-7702 containment lane, 5-chain zero-address revocation, allowance audit,
EOL upgrade gate, rebuild-not-patch for active-shell hosts. All rule_only."""
from __future__ import annotations

import copy

import pytest

from blackwatch import invariants, knowledge as kb
from blackwatch.models import ActionStatus

from conftest import run

CHAINS = ["arb", "base", "bsc", "eth", "polygon"]


def inc_of(b, playbook, posture=None):
    return next(i for i in b["incidents"] if i["playbook"] == playbook and
                (posture is None or (i["scoring"]["rule_match_level"] == "posture") == posture))


def acts(b, inc):
    return {a["action"]: a for a in b["actions"] if a["incident_id"] == inc["id"]}


def closure(b, a):
    return invariants._hard_closure(a, {x["id"]: x for x in b["actions"]})


def prop(bw, inc_id, action):
    return next(p for p in bw.desk.proposals.values() if p.incident_id == inc_id and p.action == action)


# ---------------------------------------------------------------- signer ----
def test_pause_freezes_outbound_but_keeps_revocation_lane(scanned):
    _, b = scanned
    p = acts(b, inc_of(b, "signer_abuse"))["pause_signing"]["params"]
    assert p["mode"] == "freeze_outbound"
    assert p["keep_open_lanes"] == [kb.REVOCATION_LANE] == ["eip7702_zero_addr_revocation"]
    lane = p["lane_policy"][kb.REVOCATION_LANE]
    assert lane["delegate_must_equal"] == kb.ZERO_ADDRESS and lane["max_value_usd"] == 0 and lane["isolated"]


def test_revoke_delegation_targets_all_five_chains_with_zero_address(scanned):
    _, b = scanned
    a = acts(b, inc_of(b, "signer_abuse"))
    r = a["revoke_delegation"]
    assert r["priority"] == 2 and r["depends_on"] == [a["pause_signing"]["id"]]
    p = r["params"]
    assert p["chains"] == CHAINS
    assert p["delegate_target"] == "0x0000000000000000000000000000000000000000"
    assert p["gas_payer"] == "external_relayer" and p["post_check"] == "eth_getCode == 0x"
    assert p["signing_lane"] == kb.REVOCATION_LANE


def test_revoke_runs_parallel_with_disable_and_never_waits_on_policy_restore(scanned):
    _, b = scanned
    a = acts(b, inc_of(b, "signer_abuse"))
    r, d = a["revoke_delegation"], a["disable_service_account"]
    assert r["priority"] == d["priority"] == 2
    assert {"restore_signer_policy", "disable_service_account"}.isdisjoint(closure(b, r))
    assert r["id"] not in d["depends_on"]


def test_allowance_audit_is_step3_after_revocation(scanned):
    _, b = scanned
    a = acts(b, inc_of(b, "signer_abuse"))
    au = a["audit_revoke_token_allowances"]
    assert au["priority"] == 3 and au["depends_on"] == [a["revoke_delegation"]["id"]]
    assert au["params"]["chains"] == CHAINS and au["params"]["since"].startswith("2026-10-29T20:04")


def test_revoke_executes_right_after_pause_without_waiting_on_step2_peers(scanned):
    bw, b = scanned
    sig = inc_of(b, "signer_abuse")["id"]
    pause, rev, aud = prop(bw, sig, "pause_signing"), prop(bw, sig, "revoke_delegation"), \
        prop(bw, sig, "audit_revoke_token_allowances")
    for p in (pause, rev, aud):
        bw.desk.decide(p.id, "payments-lead", True)
    with pytest.raises(PermissionError):
        bw.desk.execute(rev.id)
    bw.desk.execute(pause.id)
    assert prop(bw, sig, "disable_service_account").status == ActionStatus.proposed
    assert prop(bw, sig, "restore_signer_policy").status == ActionStatus.proposed
    assert bw.desk.execute(rev.id).status == ActionStatus.executed and rev.override is None
    assert bw.desk.execute(aud.id).status == ActionStatus.executed


# ------------------------------------------------------------ php / EOL -----
def test_eol_upgrade_hard_gated_on_segmentation(scanned):
    bw, b = scanned
    i = inc_of(b, "php2shell", posture=True)
    a = acts(b, i)
    up = a["upgrade_runtime_branch"]
    assert up["depends_on"] == [a["segment_host"]["id"]] and up["ready"] is False
    assert a["segment_host"]["ready"] and a["waf_virtual_patch"]["ready"]
    seg, upp = prop(bw, i["id"], "segment_host"), prop(bw, i["id"], "upgrade_runtime_branch")
    bw.desk.decide(upp.id, "it-lead", True)
    with pytest.raises(PermissionError):
        bw.desk.execute(upp.id)
    bw.desk.decide(seg.id, "it-lead", True)
    bw.desk.execute(seg.id)
    assert bw.desk.execute(upp.id).status == ActionStatus.executed


def test_queue_counts_after_v021(scanned):
    _, b = scanned
    s = b["summary"]
    blocked = sum(1 for a in b["actions"] if a["blocked_by"])
    assert (s["actions_total"], s["actions_ready"], blocked, s["actions_step1_pending"]) == (27, 15, 12, 13)


def test_active_shell_host_is_rebuilt_on_fixed_release(scanned):
    _, b = scanned
    p = acts(b, inc_of(b, "php2shell", posture=False))["patch_php"]["params"]
    assert p["per_host"]["web-01"] == {"method": "rebuild_from_clean_image", "min_version": "8.3.36"}
    assert p["followup_cves"] == ["CVE-2026-115560"]


def test_host_without_shell_gets_in_place_upgrade(tmp_path, demo_data):
    events, assets, ctx = demo_data
    no_shell = [e for e in events if not (e.source == "edr" and e.type == "process_start")]
    _, b = run(tmp_path, no_shell, assets, ctx)
    a = acts(b, inc_of(b, "php2shell", posture=False))
    assert "isolate_host" not in a
    assert a["patch_php"]["params"]["per_host"]["web-01"]["method"] == "in_place_upgrade"
    assert all(x["ok"] for x in b["invariants"])


# --------------------------------------------- invariants catch regressions --
@pytest.mark.parametrize("mutation,expected_fail", [
    ("close_revocation_lane", "signer_pause_keeps_revocation_lane"),
    ("drop_chain", "revocation_covers_all_chains_zero_target"),
    ("nonzero_target", "revocation_covers_all_chains_zero_target"),
    ("gate_revoke_on_policy", "revocation_parallel_never_policy_gated"),
    ("gate_revoke_on_disable", "revocation_parallel_never_policy_gated"),
    ("drop_allowance_audit", "allowance_audit_follows_revocation"),
    ("ungate_eol_upgrade", "eol_upgrade_gated_on_segmentation"),
    ("patch_shell_host_in_place", "active_shell_host_rebuilt_not_patched"),
])
def test_v021_invariants_catch_regressions(scanned, mutation, expected_fail):
    _, b0 = scanned
    b = copy.deepcopy(b0)
    sig = inc_of(b, "signer_abuse")["id"]
    eol = inc_of(b, "php2shell", posture=True)["id"]
    php = inc_of(b, "php2shell", posture=False)["id"]
    A = {(x["incident_id"], x["action"]): x for x in b["actions"]}
    rev = A[(sig, "revoke_delegation")]
    if mutation == "close_revocation_lane":
        A[(sig, "pause_signing")]["params"]["keep_open_lanes"] = []
    elif mutation == "drop_chain":
        rev["params"]["chains"] = ["eth"]
    elif mutation == "nonzero_target":
        rev["params"]["delegate_target"] = "0xdead00000000000000000000000000000000beef"
    elif mutation == "gate_revoke_on_policy":
        rev["depends_on"].append(A[(sig, "restore_signer_policy")]["id"])
    elif mutation == "gate_revoke_on_disable":
        rev["depends_on"].append(A[(sig, "disable_service_account")]["id"])
    elif mutation == "drop_allowance_audit":
        b["actions"].remove(A[(sig, "audit_revoke_token_allowances")])
    elif mutation == "ungate_eol_upgrade":
        A[(eol, "upgrade_runtime_branch")]["depends_on"] = []
    elif mutation == "patch_shell_host_in_place":
        A[(php, "patch_php")]["params"]["per_host"]["web-01"]["method"] = "in_place_upgrade"
    res = {x["name"]: x["ok"] for x in invariants.check(b)}
    assert res[expected_fail] is False
