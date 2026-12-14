"""Deterministic cross-incident evidence for the Tier-2 (Cowork) pass.

Two kinds of evidence, nothing inferred:
  shared_indicators  the same IP / address / identity / host in 2+ incidents' blast radius
  links              a network flow from a host in one incident to a host in another.
                     status="confirmed" only if the flow starts AFTER the source
                     incident's first runtime finding (i.e. after compromise);
                     earlier flows are "baseline_only" and prove reachability, not movement.
"""
from __future__ import annotations

from .models import Event, Incident

SHARED_TYPES = ("ips", "addresses", "identities", "hosts")


def shared_indicators(incidents: list[Incident]) -> list[dict]:
    seen: dict[tuple[str, str], set[str]] = {}
    for inc in incidents:
        for t in SHARED_TYPES:
            for v in inc.blast_radius.get(t, []):
                seen.setdefault((t, v), set()).add(inc.id)
    return [{"type": t, "indicator": v, "incidents": sorted(ids)}
            for (t, v), ids in sorted(seen.items()) if len(ids) >= 2]


def links(incidents: list[Incident], events: list[Event]) -> list[dict]:
    host_to_inc: dict[str, list[Incident]] = {}
    for inc in incidents:
        for h in inc.blast_radius.get("hosts", []):
            host_to_inc.setdefault(h, []).append(inc)

    grouped: dict[tuple[str, str, str, str], dict] = {}
    for e in events:
        if e.source != "net" or e.type != "flow":
            continue
        src, dst = e.attrs.get("src_host"), e.attrs.get("dst_host")
        for si in host_to_inc.get(src, []):
            for di in host_to_inc.get(dst, []):
                if si.id == di.id:
                    continue
                compromised = si.scoring.get("rule_match_level") != "posture"
                after = compromised and e.ts >= si.first_seen
                key = (si.id, di.id, src, dst)
                rec = grouped.setdefault(key, {
                    "from_incident": si.id, "to_incident": di.id, "src": src, "dst": dst,
                    "confirming_events": [], "baseline_events": [], "ports": set()})
                rec["ports"].add(str(e.attrs.get("dst_port", "?")))
                (rec["confirming_events"] if after else rec["baseline_events"]).append(e.id)

    out = []
    for rec in grouped.values():
        rec["ports"] = sorted(rec["ports"])
        rec["status"] = "confirmed" if rec["confirming_events"] else "baseline_only"
        out.append(rec)
    return sorted(out, key=lambda r: (r["status"] != "confirmed", r["from_incident"], r["dst"]))
