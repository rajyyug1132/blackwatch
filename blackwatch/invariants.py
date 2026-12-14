"""Invariants over a report bundle (pure functions of the JSON, no state needed).

Used three ways: embedded in every bundle, `blackwatch verify incidents.json`,
and the Tier-2 Cowork skill, which must refuse to brief on a failing bundle.
"""
from __future__ import annotations

from . import knowledge as kb


def _by_incident(actions: list[dict]) -> dict[str, dict[str, dict]]:
    out: dict[str, dict[str, dict]] = {}
    for a in actions:
        out.setdefault(a["incident_id"], {})[a["action"]] = a
    return out


def _hard_closure(a: dict, by_id: dict[str, dict]) -> set[str]:
    seen: set[str] = set()
    stack = list(a.get("depends_on", []))
    while stack:
        d = stack.pop()
        if d in seen or d not in by_id:
            continue
        seen.add(d)
        stack.extend(by_id[d].get("depends_on", []))
    return {by_id[d]["action"] for d in seen if d in by_id}


def check(bundle: dict) -> list[dict]:
    incidents = bundle["incidents"]
    actions = bundle["actions"]
    by_id = {a["id"]: a for a in actions}
    per_inc = _by_incident(actions)
    inc_by_id = {i["id"]: i for i in incidents}
    res: list[dict] = []

    def add(name: str, ok: bool, detail: str = ""):
        res.append({"name": name, "ok": bool(ok), "detail": detail})

    # 1. scoring: posture strictly below any active multi-stage / impact incident
    posture = [i["scoring"]["corroboration"] for i in incidents if i["scoring"]["rule_match_level"] == "posture"]
    active = [i["scoring"]["corroboration"] for i in incidents
              if i["scoring"]["rule_match_level"] in ("multi_stage", "confirmed_impact")]
    ok = not posture or not active or max(posture) < min(active)
    add("posture_scores_below_active_breach", ok, f"max posture={max(posture, default=None)}, "
                                                    f"min active={min(active, default=None)}")
    bad = [i["id"] for i in incidents if i["scoring"]["rule_match_level"] == "posture"
           and i.get("verdict") != "needs_info"]
    add("posture_verdict_is_needs_info", not bad, ", ".join(bad))

    # 2. ordering
    bad = []
    for a in actions:
        for d in a.get("depends_on", []):
            if d not in by_id or by_id[d]["incident_id"] != a["incident_id"] or by_id[d]["priority"] >= a["priority"]:
                bad.append(f"{a['id']}<-{d}")
        if a["priority"] == 1 and a.get("depends_on"):
            bad.append(f"{a['id']} is step 1 but has hard deps")
    add("hard_deps_precede_and_step1_unblocked", not bad, "; ".join(bad))

    bad = []
    for iid, acts in per_inc.items():
        pb = inc_by_id.get(iid, {}).get("playbook")
        for first, then in kb.REQUIRED_ORDER.get(pb, []):
            if first in acts and then in acts and first not in _hard_closure(acts[then], by_id):
                bad.append(f"{iid}: {first} must hard-precede {then}")
    add("required_containment_order", not bad, "; ".join(bad))

    bad = []
    for iid, acts in per_inc.items():
        pb = inc_by_id.get(iid, {}).get("playbook")
        for first, then in kb.SOFT_ORDER.get(pb, []):
            if first in acts and then in acts:
                b = acts[then]
                if acts[first]["id"] not in b.get("recommended_after", []) or acts[first]["id"] in b.get("depends_on", []):
                    bad.append(f"{iid}: {first} should be soft-before {then}")
    for a in actions:
        if a["action"] in kb.NEVER_HARD_BLOCKED and a.get("depends_on"):
            bad.append(f"{a['id']} ({a['action']}) is hard-blocked")
    add("soft_order_never_blocks", not bad, "; ".join(bad))

    bad = []
    for iid, acts in per_inc.items():
        if "isolate_host" in acts and "waf_virtual_patch" in acts:
            iso, waf = acts["isolate_host"], acts["waf_virtual_patch"]
            if waf["id"] in iso.get("depends_on", []) or iso["id"] in waf.get("depends_on", []):
                bad.append(iid)
            if waf["priority"] != 1:
                bad.append(f"{iid}: waf_virtual_patch not in step 1")
    add("waf_parallel_to_isolation", not bad, "; ".join(bad))

    # 3. actors and attacker IPs covered
    bad = []
    for i in incidents:
        acts = per_inc.get(i["id"], {})
        if i["playbook"] == "signer_abuse":
            ids = set(i["blast_radius"].get("identities", []))
            covered = set(acts.get("disable_service_account", {}).get("targets", []))
            if ids - covered:
                bad.append(f"{i['id']}: service accounts not disabled {sorted(ids - covered)}")
            if any(s in i["stages"] for s in ["policy_tamper"]):
                pol = acts.get("restore_signer_policy", {}).get("params", {}).get("assert", {})
                if pol.get("allowlist_enforced") is not True:
                    bad.append(f"{i['id']}: allowlist_enforced not restored")
        if i["playbook"] == "php2shell" and i["scoring"]["rule_match_level"] != "posture":
            ips = set(i["blast_radius"].get("ips", []))
            blocked = set(acts.get("block_ip", {}).get("targets", []))
            if ips - blocked:
                bad.append(f"{i['id']}: attacker IPs not blocked {sorted(ips - blocked)}")
    add("actors_and_attacker_ips_contained", not bad, "; ".join(bad))

    # 4. EOL never gets patch_php
    eol_hosts = {f["facts"]["host"] for i in incidents for f in i["findings"]
                 if f["stage"] == "patch_gap" and f["facts"].get("eol")}
    bad = [a["id"] for a in actions if a["action"] == "patch_php" and eol_hosts & set(a["targets"])]
    missing = [h for h in eol_hosts if not any(a["action"] == "upgrade_runtime_branch" and h in a["targets"]
                                               for a in actions)]
    add("eol_runtime_not_patched_in_place", not bad and not missing,
        f"patch_php on EOL: {bad}; no upgrade_runtime_branch for: {missing}")

    # 5. blast radius is a full union of finding entities
    bad = []
    for i in incidents:
        listed = set().union(*map(set, i["blast_radius"].values())) if i["blast_radius"] else set()
        for f in i["findings"]:
            for e in f["entities"]:
                if e not in listed and e not in {"warehouse", "comms", "organization"}:
                    bad.append(f"{i['id']}: {e}")
    add("blast_radius_is_full_union", not bad, "; ".join(sorted(set(bad))[:10]))

    # 6. fleet batching: one approval item per (incident, action)
    keys = [(a["incident_id"], a["action"]) for a in actions]
    dup = sorted({k for k in keys if keys.count(k) > 1})
    add("one_item_per_incident_action", not dup, str(dup))

    # 7. links are evidence-backed
    bad = [f"{l['from_incident']}->{l['to_incident']}" for l in bundle.get("cross_incident", {}).get("links", [])
           if l["status"] == "confirmed" and not l.get("confirming_events")]
    add("confirmed_links_have_flow_evidence", not bad, ", ".join(bad))
    return res
