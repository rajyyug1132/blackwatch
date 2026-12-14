"""Response actions with a human approval gate and a tamper-evident audit log.

The agent can only PROPOSE. A named human approves, then execution happens
through an adapter. Shipped adapters are simulated (they log what they would
do); wire real ones (Okta, CrowdStrike, Cloudflare, your BMS, your signer)
by subclassing Adapter.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .models import ActionProposal, ActionStatus


@dataclass(frozen=True)
class ActionSpec:
    name: str
    description: str
    risk: str          # low | medium | high
    reversible: bool


CATALOG: dict[str, ActionSpec] = {s.name: s for s in [
    ActionSpec("open_ticket", "Open a tracked ticket for the owning team", "low", True),
    ActionSpec("notify_dpo", "Notify the DPO/legal for breach-notification clock", "low", True),
    ActionSpec("revoke_sessions", "Revoke all IdP sessions and tokens for a user", "medium", True),
    ActionSpec("disable_account", "Disable a user account in the IdP", "medium", True),
    ActionSpec("lock_comms_channel", "Require 2-person approval on push/email broadcast service", "medium", True),
    ActionSpec("rotate_saas_credentials", "Rotate SaaS/warehouse keys and service credentials", "medium", False),
    ActionSpec("block_external_stage", "Block warehouse exports to non-corporate storage", "medium", True),
    ActionSpec("block_ip", "Block a source IP at the edge/firewall", "low", True),
    ActionSpec("restore_safe_setpoints", "Cancel attacker commands (e.g. continuous defrost) and restore safe setpoints", "medium", True),
    ActionSpec("set_controller_local_only", "Disable remote command path on OT controller", "medium", True),
    ActionSpec("dispatch_site_staff", "Page store staff to verify units and switch to manual", "low", True),
    ActionSpec("quarantine_stock", "Hold stock from units with temperature excursions", "medium", False),
    ActionSpec("reset_controller_credentials", "Replace default/shared controller credentials", "medium", False),
    ActionSpec("patch_php", "Move to a fixed PHP release (8.5.12/8.4.27/8.3.36/8.2.35); rebuild if the host ran a shell", "medium", False),
    ActionSpec("upgrade_runtime_branch", "Migrate an end-of-life PHP branch to a supported branch", "medium", False),
    ActionSpec("segment_host", "Restrict internal network paths to/from a host", "medium", True),
    ActionSpec("waf_virtual_patch", "Deploy WAF rule as a stopgap (not a fix)", "low", True),
    ActionSpec("isolate_host", "Network-isolate a host via EDR", "high", True),
    ActionSpec("rotate_app_secrets", "Rotate secrets readable by the web worker", "medium", False),
    ActionSpec("pause_signing", "Trip the signing circuit breaker (halt all outbound signing)", "high", True),
    ActionSpec("revoke_delegation", "Sign zero-address EIP-7702 authorizations per chain to clear delegated code", "high", False),
    ActionSpec("audit_revoke_token_allowances", "Audit and revoke token approvals/permits granted while delegated", "medium", True),
    ActionSpec("disable_service_account", "Disable and revoke tokens for a compromised service account", "medium", True),
    ActionSpec("restore_signer_policy", "Re-apply known-good signer policy (e.g. allowlist_enforced=true)", "medium", True),
    ActionSpec("notify_issuers_for_freeze", "Send tx hashes to token issuers/exchanges to freeze funds", "low", True),
    ActionSpec("rotate_signer_credentials", "Rotate signer service credentials and approval keys", "high", False),
]}


class Adapter:
    def execute(self, p: ActionProposal) -> str:
        extra = f" params={p.params}" if p.params else ""
        return f"[SIMULATED] would run {p.action} on {', '.join(p.targets)}{extra}"


class AuditLog:
    """Append-only JSONL; each line carries the hash of the previous one."""

    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last_hash(self) -> str:
        if not self.path.exists():
            return "0" * 64
        lines = self.path.read_text().strip().splitlines()
        return json.loads(lines[-1])["hash"] if lines else "0" * 64

    def write(self, kind: str, data: dict) -> None:
        rec = {"ts": datetime.now(timezone.utc).isoformat(), "kind": kind, "data": data,
               "prev": self._last_hash()}
        rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest()
        with self.path.open("a") as fh:
            fh.write(json.dumps(rec, default=str) + "\n")

    def verify(self) -> bool:
        prev = "0" * 64
        if not self.path.exists():
            return True
        for line in self.path.read_text().strip().splitlines():
            rec = json.loads(line)
            h = rec.pop("hash")
            if rec["prev"] != prev:
                return False
            if hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest() != h:
                return False
            prev = h
        return True


HUMAN_PREFIX_BLOCKLIST = ("gemini", "rules", "agent", "claude", "cowork")


def _require_human(name: str | None) -> str:
    if not name or not name.strip() or name.lower().startswith(HUMAN_PREFIX_BLOCKLIST):
        raise PermissionError("this needs a named human (--by <name>); agents cannot approve or override")
    return name.strip()


class ResponseDesk:
    def __init__(self, audit: AuditLog, adapter: Adapter | None = None):
        self.audit = audit
        self.adapter = adapter or Adapter()
        self.proposals: dict[str, ActionProposal] = {}

    @staticmethod
    def pid(incident_id: str, action: str) -> str:
        # one approval item per (incident, action): identical actions are fleet-batched (fix #6)
        return "act_" + hashlib.sha1(f"{incident_id}|{action}".encode()).hexdigest()[:8]

    def propose(self, incident_id: str, action: str, targets: list[str], rationale: str,
                proposed_by: str, priority: int = 1, tier: int = 1,
                depends_on: list[str] | None = None, recommended_after: list[str] | None = None,
                params: dict | None = None) -> ActionProposal | str:
        spec = CATALOG.get(action)
        if spec is None:
            return f"unknown action '{action}'. Allowed: {sorted(CATALOG)}"
        targets = [t for t in dict.fromkeys(targets) if t]  # de-dupe, keep order
        if not targets:
            return f"no targets for {action}"
        pid = self.pid(incident_id, action)
        if pid in self.proposals:  # merge targets into the existing batch
            p = self.proposals[pid]
            p.targets = list(dict.fromkeys(p.targets + targets))
            return p
        p = ActionProposal(id=pid, incident_id=incident_id, action=action, targets=targets,
                           rationale=rationale[:600], risk=spec.risk, reversible=spec.reversible,
                           proposed_by=proposed_by, priority=priority, tier=tier,
                           depends_on=list(depends_on or []), recommended_after=list(recommended_after or []),
                           params=params or {})
        self.proposals[pid] = p
        self.audit.write("propose", p.model_dump(mode="json"))
        return p

    # -- queue views -----------------------------------------------------------
    def blocking(self, p: ActionProposal) -> list[str]:
        """Hard prerequisites not yet executed. Soft recommended_after never appears here."""
        return [d for d in p.depends_on
                if d not in self.proposals or self.proposals[d].status != ActionStatus.executed]

    def ready(self) -> list[ActionProposal]:
        return [p for p in self.proposals.values()
                if p.status in (ActionStatus.proposed, ActionStatus.approved) and not self.blocking(p)]

    # -- decisions -------------------------------------------------------------
    def decide(self, pid: str, approver: str, approve: bool) -> ActionProposal:
        p = self.proposals[pid]
        if p.status != ActionStatus.proposed:
            raise ValueError(f"{pid} is already {p.status.value}")
        who = _require_human(approver)
        p.status = ActionStatus.approved if approve else ActionStatus.rejected
        p.approved_by = who
        self.audit.write("approve" if approve else "reject", {"id": pid, "by": who})
        return p

    def approve_step(self, step: int, approver: str) -> list[ActionProposal]:
        """One-command approval of every pending action at a given step. Still needs --by."""
        who = _require_human(approver)
        batch = [p for p in self.proposals.values()
                 if p.priority == step and p.status == ActionStatus.proposed]
        for p in batch:
            p.status = ActionStatus.approved
            p.approved_by = who
        self.audit.write("approve_step", {"step": step, "by": who, "ids": [p.id for p in batch]})
        return batch

    def execute(self, pid: str, override_by: str | None = None,
                override_reason: str | None = None) -> ActionProposal:
        p = self.proposals[pid]
        if p.status != ActionStatus.approved:
            raise PermissionError(f"{pid} is {p.status.value}; only approved actions execute")
        blocked = self.blocking(p)
        if blocked:
            if not (override_by and override_reason and override_reason.strip()):
                names = [f"{d} ({self.proposals[d].action})" if d in self.proposals else d for d in blocked]
                raise PermissionError(f"{pid} ({p.action}) is blocked by unexecuted prerequisites: "
                                      f"{', '.join(names)}. Override needs --by <name> and --reason")
            who = _require_human(override_by)
            p.override = {"by": who, "reason": override_reason.strip()[:300], "skipped": blocked}
            self.audit.write("order_override", {"id": pid, **p.override})
        try:
            p.result = self.adapter.execute(p)
            p.status = ActionStatus.executed
        except Exception as exc:  # adapter failure must not crash the desk
            p.result = f"error: {exc}"
            p.status = ActionStatus.failed
        self.audit.write("execute", {"id": pid, "status": p.status.value, "result": p.result})
        return p
