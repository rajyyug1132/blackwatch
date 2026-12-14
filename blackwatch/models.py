"""Core data models shared by detectors, the agent and the response layer."""
from __future__ import annotations

import hashlib
from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, model_validator


class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @property
    def rank(self) -> int:
        return ["low", "medium", "high", "critical"].index(self.value)

    @classmethod
    def max(cls, *sevs: "Severity") -> "Severity":
        return max(sevs, key=lambda s: s.rank)

    def bump(self) -> "Severity":
        order = list(Severity)
        return order[min(self.rank + 1, len(order) - 1)]


class Event(BaseModel):
    """One normalized log/telemetry record.

    source: idp | warehouse | comms | ot | edr | web | signer
    """

    id: str = ""
    ts: datetime
    source: str
    type: str
    actor: str | None = None
    asset: str | None = None
    site: str | None = None
    attrs: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _auto_id(self) -> "Event":
        if not self.id:
            raw = f"{self.ts.isoformat()}|{self.source}|{self.type}|{self.actor}|{self.asset}|{sorted(self.attrs.items())}"
            self.id = "ev_" + hashlib.sha1(raw.encode()).hexdigest()[:10]
        return self


class Asset(BaseModel):
    """Inventory entry. kind: web_server | ot_controller | signing_service | saas | comms_channel | endpoint"""

    id: str
    kind: str
    owner: str | None = None
    internet_exposed: bool = False
    vendor: str | None = None
    product: str | None = None
    version: str | None = None
    site: str | None = None
    tags: list[str] = Field(default_factory=list)
    attrs: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    id: str
    playbook: str
    stage: str
    title: str
    severity: Severity
    ts: datetime
    entities: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)  # event ids or asset ids
    summary: str
    mitre: list[str] = Field(default_factory=list)
    facts: dict[str, Any] = Field(default_factory=dict)  # structured, machine-readable detector output


class Incident(BaseModel):
    id: str
    playbook: str
    title: str
    severity: Severity
    first_seen: datetime
    last_seen: datetime
    findings: list[Finding]
    entities: list[str]
    stages: list[str]
    status: str = "open"  # open | triaged | contained | closed
    triage: dict[str, Any] | None = None
    scoring: dict[str, Any] = Field(default_factory=dict)
    blast_radius: dict[str, list[str]] = Field(default_factory=dict)

    @property
    def span_minutes(self) -> float:
        return round((self.last_seen - self.first_seen).total_seconds() / 60, 1)


class ActionStatus(str, Enum):
    proposed = "proposed"
    approved = "approved"
    rejected = "rejected"
    executed = "executed"
    failed = "failed"


class ActionProposal(BaseModel):
    """One approval item. Identical actions across a fleet are batched into `targets`.

    depends_on        HARD prerequisites (proposal ids). execute() refuses until all are
                      executed, unless a named human overrides with a reason.
    recommended_after SOFT, advisory ordering only. Never blocks anything.
    """

    id: str
    incident_id: str
    action: str
    targets: list[str]
    rationale: str
    risk: str
    reversible: bool
    proposed_by: str  # "rules" | "gemini:<model>"
    priority: int = 1          # step number in the containment sequence (1 = first)
    tier: int = 1              # 1 contain · 2 eradicate · 3 recover
    depends_on: list[str] = Field(default_factory=list)
    recommended_after: list[str] = Field(default_factory=list)
    params: dict[str, Any] = Field(default_factory=dict)
    status: ActionStatus = ActionStatus.proposed
    approved_by: str | None = None
    result: str | None = None
    override: dict[str, Any] | None = None

    @property
    def target(self) -> str:
        return ",".join(self.targets)
