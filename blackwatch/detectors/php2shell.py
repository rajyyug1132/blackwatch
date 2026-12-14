"""PHP2Shell: patch-gap posture plus runtime signs of web-worker RCE."""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta

from .. import knowledge as kb
from ..models import Event, Finding, Severity
from . import Context, make_finding

PB = "php2shell"
_VER = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def php_status(version: str | None) -> tuple[str, str]:
    """Return (status, note). status: patched | vulnerable | eol | unknown."""
    if not version:
        return "unknown", "no version in inventory"
    m = _VER.search(version)
    if not m:
        return "unknown", f"unparseable version {version!r}"
    v = tuple(int(x) for x in m.groups())
    branch = f"{v[0]}.{v[1]}"
    fixed = kb.PHP_FIXED.get(branch)
    if fixed is None:
        if v < (8, 2, 0):
            note = "branch has no upstream fix"
            if re.search(r"plesk|backport|deb|el\d", version, re.I):
                note += "; vendor backport claimed - verify against vendor advisory"
            return "eol", note
        return "unknown", f"branch {branch} not in knowledge base"
    if v >= fixed:
        return "patched", f">= {'.'.join(map(str, fixed))}"
    return "vulnerable", f"needs >= {'.'.join(map(str, fixed))}"


def detect(events: list[Event], ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    vulnerable_hosts: set[str] = set()
    from datetime import datetime, timezone
    t0 = events[0].ts if events else datetime.now(timezone.utc)

    for a in ctx.assets.values():
        if (a.product or "").lower() != "php":
            continue
        status, note = php_status(a.version)
        if status in {"vulnerable", "eol"}:
            vulnerable_hosts.add(a.id)
            sev = Severity.critical if a.internet_exposed else Severity.high
            findings.append(make_finding(
                PB, "patch_gap", f"{a.id} runs PHP {a.version} ({status})", sev,
                t0, [a.id], [a.id],
                f"{', '.join(kb.PHP_CVES)} unauthenticated RCE; {note}. "
                f"internet_exposed={a.internet_exposed}. PHP says updating is the only safe fix. "
                f"Also check {kb.PHP_FOLLOWUP_CVE} (session upload progress), not fixed by the 21 Oct releases.",
                ["T1190"], facts={"host": a.id, "php_status": status, "eol": status == "eol",
                                  "version": a.version, "internet_exposed": a.internet_exposed}))

    # Worker crash spikes: memory-corruption exploitation tends to crash workers first.
    crashes: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.source == "web" and e.type in {"worker_crash", "worker_oom"}:
            crashes[e.asset or "?"].append(e)
    for host, evs in crashes.items():
        evs.sort(key=lambda x: x.ts)
        for i, e in enumerate(evs):
            burst = [x for x in evs[i:] if x.ts - e.ts <= timedelta(minutes=10)]
            if len(burst) >= 5:
                findings.append(make_finding(
                    PB, "exploit_attempts", f"PHP worker crash burst on {host}",
                    Severity.high if host in vulnerable_hosts else Severity.medium, burst[-1].ts,
                    [host] + sorted({str(x.attrs.get('client_ip')) for x in burst}),
                    [x.id for x in burst],
                    f"{len(burst)} worker crashes/OOMs in 10 min. Consistent with memory-corruption probing "
                    "(CVE-2026-109618 is an out-of-memory corruption RCE).", ["T1190"],
                    facts={"host": host, "attacker_ips": sorted({str(x.attrs.get("client_ip"))
                                                                 for x in burst if x.attrs.get("client_ip")})}))
                break

    # Web worker spawning a shell or downloader = likely RCE achieved.
    for e in events:
        if e.source == "edr" and e.type == "process_start":
            parent = str(e.attrs.get("parent", "")).split("/")[-1]
            child = str(e.attrs.get("process", "")).split("/")[-1]
            if parent in kb.WEB_WORKER_PARENTS and child in kb.SUSPICIOUS_CHILDREN:
                findings.append(make_finding(
                    PB, "webshell_execution", f"{parent} spawned {child} on {e.asset}", Severity.critical,
                    e.ts, [e.asset or "", e.actor or ""], [e.id],
                    f"Web worker {parent} started {child} (cmdline is attacker-controlled data, "
                    f"length {len(str(e.attrs.get('cmdline', '')))}). Host vulnerable={e.asset in vulnerable_hosts}.",
                    ["T1059.004", "T1105"], facts={"host": e.asset, "parent": parent, "child": child,
                                                   "run_as": e.actor}))
    return findings
