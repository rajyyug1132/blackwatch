"""Group findings into incidents. Black October's lesson is dwell-time
compression: an attacker goes from foothold to impact in minutes, so we
correlate kill-chain stages per playbook and escalate on multi-stage chains."""
from __future__ import annotations

import hashlib
from datetime import timedelta

from . import knowledge as kb
from .models import Finding, Incident, Severity

WINDOW = timedelta(hours=24)
POSTURE_STAGES = {"patch_gap", "exposed_controller"}


def correlate(findings: list[Finding]) -> list[Incident]:
    incidents: list[Incident] = []
    by_pb: dict[str, list[Finding]] = {}
    for f in sorted(findings, key=lambda f: f.ts):
        by_pb.setdefault(f.playbook, []).append(f)

    for pb, fs in by_pb.items():
        clusters: list[list[Finding]] = []
        for f in fs:
            placed = False
            for c in clusters:
                ents = set().union(*(x.entities for x in c))
                close = f.ts - c[-1].ts <= WINDOW
                # posture findings attach to any runtime cluster touching the same asset
                if (ents & set(f.entities)) and (close or f.stage in POSTURE_STAGES):
                    c.append(f)
                    placed = True
                    break
            if not placed:
                clusters.append([f])
        clusters = _merge(clusters)
        # fold posture-only clusters into one exposure incident per playbook
        posture = [c for c in clusters if all(f.stage in POSTURE_STAGES for f in c)]
        clusters = [c for c in clusters if c not in posture]
        if posture:
            clusters.append(sorted([f for c in posture for f in c], key=lambda f: f.ts))
        for c in clusters:
            incidents.append(_build(pb, c))
    return sorted(incidents, key=lambda i: (-i.severity.rank, i.first_seen))


def _merge(clusters: list[list[Finding]]) -> list[list[Finding]]:
    merged = True
    while merged:
        merged = False
        for i in range(len(clusters)):
            for j in range(i + 1, len(clusters)):
                a = set().union(*(x.entities for x in clusters[i]))
                b = set().union(*(x.entities for x in clusters[j]))
                if a & b:
                    clusters[i] = sorted(clusters[i] + clusters[j], key=lambda f: f.ts)
                    del clusters[j]
                    merged = True
                    break
            if merged:
                break
    return clusters


def _build(pb: str, c: list[Finding]) -> Incident:
    sev = Severity.max(*(f.severity for f in c))
    runtime_stages = {f.stage for f in c if f.stage not in POSTURE_STAGES}
    stages = sorted({f.stage for f in c}, key=lambda s: [f.stage for f in c].index(s))
    if len(runtime_stages) >= 2:
        sev = sev.bump()  # multi-stage chain observed
    ents = sorted(set().union(*(f.entities for f in c)))
    iid = "inc_" + hashlib.sha1((pb + "|".join(f.id for f in c)).encode()).hexdigest()[:8]
    name = kb.PLAYBOOKS.get(pb, {}).get("name", pb)
    only_posture = not runtime_stages
    runtime = [f for f in c if f.stage not in POSTURE_STAGES] or c
    top = max(runtime, key=lambda f: (f.severity.rank, f.ts))
    title = f"{'[posture] ' if only_posture else ''}{name}: {top.title}"
    # span = attack window (runtime findings only), the dwell-time metric that matters
    return Incident(id=iid, playbook=pb, title=title, severity=sev,
                    first_seen=runtime[0].ts, last_seen=runtime[-1].ts, findings=c,
                    entities=ents, stages=stages)
