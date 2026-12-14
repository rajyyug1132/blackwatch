"""Deterministic detectors. They run first and cheaply; the LLM only triages
what they surface, so a model outage never blinds the pipeline."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

from ..models import Asset, Event, Finding, Severity


@dataclass
class Context:
    """Company-specific baselines. Load from config/policy.json in real use."""

    comms_broadcasters: set[str] = field(default_factory=lambda: {"release-bot", "crm-campaigns"})
    bms_sources: set[str] = field(default_factory=set)            # IPs/hosts allowed to command OT
    signer_allowlist: set[str] = field(default_factory=set)        # destination addresses
    delegate_allowlist: set[str] = field(default_factory=set)      # approved EIP-7702 delegates
    change_windows: list[tuple[datetime, datetime]] = field(default_factory=list)
    safe_setpoints: dict[str, float] = field(default_factory=dict)  # unit_class -> C
    assets: dict[str, Asset] = field(default_factory=dict)

    def in_change_window(self, ts: datetime) -> bool:
        return any(a <= ts <= b for a, b in self.change_windows)


def fid(*parts: str) -> str:
    return "f_" + hashlib.sha1("|".join(parts).encode()).hexdigest()[:10]


def make_finding(playbook: str, stage: str, title: str, sev: Severity, ts: datetime,
                 entities: list[str], evidence: list[str], summary: str,
                 mitre: list[str] | None = None, facts: dict | None = None) -> Finding:
    return Finding(id=fid(playbook, stage, *entities, *evidence), playbook=playbook,
                   stage=stage, title=title, severity=sev, ts=ts,
                   entities=sorted(set(e for e in entities if e)), evidence=evidence,
                   summary=summary, mitre=mitre or [], facts=facts or {})


Detector = Callable[[list[Event], Context], list[Finding]]


def all_detectors() -> list[Detector]:
    from . import identity_exfil, ot_controller, php2shell, signer_abuse
    return [identity_exfil.detect, ot_controller.detect, php2shell.detect, signer_abuse.detect]


def run_all(events: list[Event], ctx: Context) -> list[Finding]:
    events = sorted(events, key=lambda e: e.ts)
    out: dict[str, Finding] = {}
    for det in all_detectors():
        for f in det(events, ctx):
            out[f.id] = f
    return sorted(out.values(), key=lambda f: f.ts)
