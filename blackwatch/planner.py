"""Deterministic containment planner (fixes #2, #3, #4, #6).

Each playbook emits ordered steps. Two kinds of edges:
  depends_on         HARD: blocks execute() until the prerequisite has executed
  recommended_after  SOFT: advisory sequencing only, never blocks

`priority` (the step number) is the longest path over both edge kinds, so the
queue reads in the intended order. Readiness uses hard edges only, so e.g.
dispatch_site_staff shows as step 4 yet can be executed immediately.
One proposal per (incident, action): identical actions are fleet-batched.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import knowledge as kb
from .detectors import Context
from .models import Asset, Incident

SIGNER_REQUIRED_POLICY = {"allowlist_enforced": True}


@dataclass
class Step:
    action: str
    targets: list[str]
    tier: int
    rationale: str
    depends_on: list[str] = field(default_factory=list)        # action names (same incident)
    recommended_after: list[str] = field(default_factory=list)  # action names (same incident)
    params: dict = field(default_factory=dict)


def _facts(inc: Incident, stage: str, key: str) -> list:
    out: list = []
    for f in inc.findings:
        if f.stage == stage and key in f.facts and f.facts[key] is not None:
            v = f.facts[key]
            out.extend(v if isinstance(v, list) else [v])
    return list(dict.fromkeys(out))


def _kind(inc: Incident, assets: dict[str, Asset], kind: str) -> list[str]:
    return [h for h in inc.blast_radius.get("hosts", []) if h in assets and assets[h].kind == kind]


# ---------------------------------------------------------------------------
def _identity(inc: Incident, ctx: Context, assets: dict[str, Asset]) -> list[Step]:
    st = set(inc.stages)
    users = inc.blast_radius.get("identities", [])
    steps = [Step("revoke_sessions", users, 1, "Kill attacker sessions/tokens for the taken-over account.")]
    if st & {"anomalous_login", "bulk_exfil", "comms_hijack"}:
        steps.append(Step("disable_account", users, 1, "Account used after an unverified reset; disable until re-proofed."))
    if "comms_hijack" in st:
        steps.append(Step("lock_comms_channel", _kind(inc, assets, "comms_channel"), 1,
                          "Company push channel was used to send an extortion message; require 2-person approval."))
    if "bulk_exfil" in st:
        wh = _kind(inc, assets, "saas")
        steps += [
            Step("block_external_stage", wh, 1, "Stop further exports to non-corporate storage."),
            Step("notify_dpo", ["organization"], 1, "Personal data likely exported; start breach-notification clock."),
            Step("rotate_saas_credentials", wh, 2, "Rotate warehouse keys after the account is contained.",
                 depends_on=["revoke_sessions", "disable_account"]),
        ]
    return steps


def _ot(inc: Incident, ctx: Context, assets: dict[str, Asset]) -> list[Step]:
    st = set(inc.stages)
    attacked = [c for c in _facts(inc, "unauthorized_command", "controller") if c]
    controllers = inc.blast_radius.get("controllers", [])
    # default_creds first (they are the easiest re-entry path)
    creds_order = sorted(controllers, key=lambda c: (not assets[c].attrs.get("default_creds", False), c))
    steps: list[Step] = []
    if attacked:
        ips = sorted(set(_facts(inc, "unauthorized_command", "src")) & set(inc.blast_radius.get("ips", [])))
        setpoints = {**kb.DEFAULT_SAFE_SETPOINTS, **ctx.safe_setpoints}
        unit = lambda c: assets[c].attrs.get("unit_class", "freezer")
        cancels = sorted({(f.facts.get("command"), str(f.facts.get("value"))) for f in inc.findings
                          if f.stage == "unauthorized_command" and f.facts.get("command") == "force_defrost"})
        if ips:
            steps.append(Step("block_ip", ips, 1, "Cut the attacker's command source at the edge first."))
        steps += [
            Step("restore_safe_setpoints", sorted(attacked), 1,
                 "Cancel attacker commands and put units back to safe setpoints while the central path still works.",
                 depends_on=["block_ip"],
                 params={"cancel": [{"command": c, "value": v} for c, v in cancels],
                         "setpoints_c": {c: setpoints.get(unit(c), setpoints["freezer"]) for c in sorted(attacked)}}),
            Step("set_controller_local_only", sorted(attacked), 1,
                 "Close the remote command path once setpoints are restored.",
                 depends_on=["restore_safe_setpoints"]),
            Step("dispatch_site_staff", inc.blast_radius.get("sites", []), 1,
                 "Staff verify units on site. Advisory order only: never waits on IT approvals.",
                 recommended_after=["set_controller_local_only"]),
        ]
        excursion = _facts(inc, "temp_excursion", "controller")
        if excursion:
            steps.append(Step("quarantine_stock", sorted(excursion), 1,
                              "Hold stock from units that breached temperature limits. Advisory order only.",
                              recommended_after=["set_controller_local_only"]))
    steps.append(Step("reset_controller_credentials", creds_order, 2,
                      "Replace controller credentials, default-credential units first.",
                      depends_on=["set_controller_local_only"] if attacked else [],
                      recommended_after=["dispatch_site_staff", "quarantine_stock"],
                      params={"default_creds_first": [c for c in creds_order if assets[c].attrs.get("default_creds")]}))
    if not attacked:  # posture only: close exposure before credential work
        steps.insert(0, Step("set_controller_local_only", creds_order, 1, "Exposed controllers: remove remote path."))
    return steps


def _php(inc: Incident, ctx: Context, assets: dict[str, Asset]) -> list[Step]:
    st = set(inc.stages)
    status = {f.facts["host"]: f.facts.get("php_status") for f in inc.findings if f.stage == "patch_gap"}
    status_ver = {f.facts["host"]: f.facts.get("version") for f in inc.findings if f.stage == "patch_gap"}
    patchable = sorted(h for h, s in status.items() if s == "vulnerable")
    eol = sorted(h for h, s in status.items() if s == "eol")
    active_hosts = sorted(set(_facts(inc, "webshell_execution", "host") + _facts(inc, "exploit_attempts", "host")))
    attacker_ips = sorted(set(_facts(inc, "exploit_attempts", "attacker_ips")))
    steps: list[Step] = []
    if active_hosts:
        gate: list[str] = []
        if "webshell_execution" in st:
            steps.append(Step("isolate_host", sorted(set(_facts(inc, "webshell_execution", "host"))), 1,
                              "Web worker spawned a shell: isolate before anything else touches the host."))
            gate.append("isolate_host")
        if attacker_ips:
            steps.append(Step("block_ip", attacker_ips, 1, "Block exploit sources seen in worker-crash bursts."))
            gate.append("block_ip")
        steps.append(Step("waf_virtual_patch", active_hosts, 1,
                          "Stopgap rule in parallel with isolation (independent; does not gate isolate_host)."))
        if "webshell_execution" in st:
            steps.append(Step("rotate_app_secrets", active_hosts, 2,
                              "Secrets readable by the worker are burned; rotate after containment.", depends_on=gate))
        if patchable:
            shell_hosts = set(_facts(inc, "webshell_execution", "host"))
            steps.append(Step("patch_php", patchable, 2,
                              "Fixed releases are the only real fix. A host that ran an attacker shell is rebuilt "
                              "from a clean image on the fixed release, never patched in place.",
                              depends_on=gate,
                              params={"per_host": {h: {"method": "rebuild_from_clean_image" if h in shell_hosts
                                                       else "in_place_upgrade",
                                                       "min_version": _php_fix(status_ver.get(h))}
                                                   for h in patchable},
                                      "followup_cves": [kb.PHP_FOLLOWUP_CVE]}))
        if eol:
            steps.append(Step("upgrade_runtime_branch", eol, 2, "EOL branch has no upstream fix.", depends_on=gate))
        return steps
    # posture only
    if eol:
        steps += [Step("segment_host", eol, 1, "EOL PHP has no upstream fix: cut internal paths to it."),
                  Step("waf_virtual_patch", eol + patchable, 1, "Virtual patch while the runtime is migrated."),
                  Step("upgrade_runtime_branch", eol, 2, "Move off the EOL branch (patch_php cannot apply). "
                       "Gated on segmentation so the migration never runs on a host still reachable from "
                       "compromised neighbours.", depends_on=["segment_host"])]
    if patchable:
        steps += [Step("waf_virtual_patch", patchable, 1, "Virtual patch until the upgrade lands."),
                  Step("patch_php", patchable, 2, "Upgrade to the fixed release for this branch.")]
    return steps


def _signer(inc: Incident, ctx: Context, assets: dict[str, Asset]) -> list[Step]:
    st = set(inc.stages)
    signers = _kind(inc, assets, "signing_service")
    service_accts = sorted(set(_facts(inc, "policy_tamper", "actor") + _facts(inc, "delegation", "actor")
                               + _facts(inc, "drain_burst", "actors") + _facts(inc, "unlisted_destination", "actor")))
    delegated = "delegation" in st
    chains = inc.blast_radius.get("chains", [])
    pause_params = {"mode": "freeze_outbound",
                    "keep_open_lanes": [kb.REVOCATION_LANE] if delegated else []}
    if delegated:
        pause_params["lane_policy"] = {kb.REVOCATION_LANE: {
            "tx_type": "eip7702_authorization", "delegate_must_equal": kb.ZERO_ADDRESS,
            "max_value_usd": 0, "isolated": True}}
    steps = [Step("pause_signing", signers, 1,
                  "Freeze all outbound transfers now"
                  + ("; keep only the isolated zero-address revocation lane open so the delegation can be "
                     "cleared without reopening the signer." if delegated else "."),
                  params=pause_params)]
    dests = sorted(set(_facts(inc, "drain_burst", "dest_addresses") + _facts(inc, "unlisted_destination", "dest")))
    if dests:
        steps.append(Step("notify_issuers_for_freeze", dests, 1,
                          "Freeze windows are minutes long; send destinations to issuers/exchanges now.",
                          params={"chains": inc.blast_radius.get("chains", [])}))
    if service_accts:
        steps.append(Step("disable_service_account", service_accts, 1,
                          "Account that changed policy / signed the drain is compromised.", depends_on=["pause_signing"]))
    if "policy_tamper" in st:
        steps.append(Step("restore_signer_policy", signers, 1, "Re-apply known-good policy.",
                          depends_on=["pause_signing"],
                          params={"policy_ids": _facts(inc, "policy_tamper", "policy_id"),
                                  "restore": "last_known_good", "assert": SIGNER_REQUIRED_POLICY}))
    if delegated:
        first_delegation = min((f.ts for f in inc.findings if f.stage == "delegation"), default=inc.first_seen)
        steps.append(Step("revoke_delegation", signers, 1,
                          "Delegated code can be called without new signatures. Clear it on every chain "
                          "(a chain_id 0 authorization is valid on all EIP-7702 chains), in parallel with "
                          "disabling the service account; never wait on the allowlist restore.",
                          depends_on=["pause_signing"],
                          params={"chains": chains, "delegate_target": kb.ZERO_ADDRESS,
                                  "gas_payer": kb.REVOCATION_GAS_PAYER, "post_check": kb.REVOCATION_POST_CHECK,
                                  "signing_lane": kb.REVOCATION_LANE,
                                  "observed_delegates": _facts(inc, "delegation", "delegate"),
                                  "observed_on": _facts(inc, "delegation", "chain")}))
        steps.append(Step("audit_revoke_token_allowances", signers, 2,
                          "Approvals and permits granted while the wallet was delegated survive revocation.",
                          depends_on=["revoke_delegation"],
                          params={"chains": chains, "scopes": kb.ALLOWANCE_SCOPES,
                                  "since": first_delegation.isoformat()}))
    steps.append(Step("rotate_signer_credentials", signers, 2, "Rotate signer credentials and approval keys.",
                      depends_on=["pause_signing"] + (["disable_service_account"] if service_accts else [])))
    return steps


def _php_fix(version: str | None) -> str | None:
    import re
    m = re.match(r"(\d+)\.(\d+)", version or "")
    fixed = kb.PHP_FIXED.get(f"{m.group(1)}.{m.group(2)}") if m else None
    return ".".join(map(str, fixed)) if fixed else None


BUILDERS = {"identity_saas_exfil": _identity, "ot_cold_chain": _ot, "php2shell": _php, "signer_abuse": _signer}


def plan(inc: Incident, ctx: Context, assets: dict[str, Asset]) -> list[Step]:
    steps = BUILDERS.get(inc.playbook, lambda *_: [])(inc, ctx, assets)
    merged: dict[str, Step] = {}
    for s in steps:  # fleet-batch: one step per action
        if s.action in merged:
            m = merged[s.action]
            m.targets = list(dict.fromkeys(m.targets + s.targets))
            m.depends_on = list(dict.fromkeys(m.depends_on + s.depends_on))
            m.recommended_after = list(dict.fromkeys(m.recommended_after + s.recommended_after))
        else:
            merged[s.action] = s
    present = set(merged)
    for s in merged.values():  # drop edges to actions that weren't planned
        s.depends_on = [a for a in s.depends_on if a in present]
        s.recommended_after = [a for a in s.recommended_after if a in present and a not in s.depends_on]
    return [s for s in merged.values() if s.targets]


def priorities(steps: list[Step]) -> dict[str, int]:
    by = {s.action: s for s in steps}
    memo: dict[str, int] = {}

    def depth(a: str, seen: frozenset = frozenset()) -> int:
        if a in memo:
            return memo[a]
        if a in seen:
            raise ValueError(f"cycle in containment plan at {a}")
        prev = by[a].depends_on + by[a].recommended_after
        memo[a] = 1 + max((depth(p, seen | {a}) for p in prev), default=0)
        return memo[a]

    return {a: depth(a) for a in by}


def apply(inc: Incident, ctx: Context, assets: dict[str, Asset], desk, proposer: str = "rules") -> list:
    steps = plan(inc, ctx, assets)
    prio = priorities(steps)
    out = []
    for s in sorted(steps, key=lambda s: (prio[s.action], s.action)):
        p = desk.propose(inc.id, s.action, s.targets, s.rationale, proposer,
                         priority=prio[s.action], tier=s.tier,
                         depends_on=[desk.pid(inc.id, a) for a in s.depends_on],
                         recommended_after=[desk.pid(inc.id, a) for a in s.recommended_after],
                         params=s.params)
        out.append(p)
    return out
