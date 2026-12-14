"""ASOS pattern: social-engineered account -> warehouse export -> comms hijack."""
from __future__ import annotations

from datetime import timedelta

from .. import knowledge as kb
from ..models import Event, Finding, Severity
from . import Context, make_finding

PB = "identity_saas_exfil"
CHAIN_WINDOW = timedelta(hours=24)


def detect(events: list[Event], ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    risky_reset: dict[str, Event] = {}   # user -> reset event
    known_geo: dict[str, set[str]] = {}

    for e in events:
        user = e.actor or ""

        # Stage 1: helpdesk / MFA reset without strong caller verification
        if e.source == "idp" and e.type in kb.IDP_RISKY_TYPES:
            verified = e.attrs.get("caller_verified", True)
            via = e.attrs.get("requested_via", "")
            if not verified or via in {"phone", "chat"}:
                risky_reset[user] = e
                findings.append(make_finding(
                    PB, "account_takeover_setup",
                    f"Unverified {e.type} for {user}", Severity.medium, e.ts, [user], [e.id],
                    f"{e.type} requested via {via or 'unknown'} with caller_verified={verified}. "
                    "Black October/ASOS began with an attacker impersonating a trusted contact.",
                    ["T1656"], facts={"user": user, "requested_via": via, "caller_verified": verified}))

        # Stage 2: login from a never-seen country/ASN, worse if right after a reset
        if e.source == "idp" and e.type == "login_success":
            geo = f"{e.attrs.get('country')}/{e.attrs.get('asn')}"
            seen = known_geo.setdefault(user, set())
            if seen and geo not in seen:
                reset = risky_reset.get(user)
                after_reset = reset is not None and e.ts - reset.ts <= CHAIN_WINDOW
                sev = Severity.high if after_reset else Severity.medium
                ev = [e.id] + ([reset.id] if after_reset else [])
                ip = str(e.attrs.get("ip", "")) or None
                findings.append(make_finding(
                    PB, "anomalous_login", f"New-geo login for {user} ({geo})", sev, e.ts,
                    [user, ip or ""], ev,
                    f"First login from {geo}" + (" within 24h of an unverified reset." if after_reset else "."),
                    ["T1078"], facts={"user": user, "geo": geo, "ip": ip, "after_reset": after_reset}))
            seen.add(geo)

        # Stage 3: bulk export from the data warehouse
        if e.source == "warehouse" and e.type in {"query", "export"}:
            rows = int(e.attrs.get("rows", 0))
            stage = str(e.attrs.get("stage", ""))
            external = bool(stage) and not stage.startswith(kb.EXFIL_STAGE_PREFIXES_TRUSTED)
            if rows >= kb.EXFIL_ROWS_THRESHOLD or external:
                sev = Severity.critical if (external and rows >= kb.EXFIL_ROWS_THRESHOLD) else Severity.high
                if user in risky_reset:
                    sev = Severity.critical
                findings.append(make_finding(
                    PB, "bulk_exfil", f"Bulk warehouse export by {user}", sev, e.ts,
                    [user, e.asset or "warehouse"], [e.id],
                    f"{rows:,} rows from {e.attrs.get('table', '?')}"
                    + (f" to untrusted stage {stage}" if external else ""),
                    ["T1530", "T1567"], facts={"user": user, "warehouse": e.asset, "rows": rows,
                                               "external_stage": stage if external else None}))

        # Stage 4: company comms channel used by an unexpected sender or with extortion text
        if e.source == "comms" and e.type in {"push_broadcast", "email_broadcast", "sms_broadcast"}:
            text = str(e.attrs.get("text", "")).lower()
            hits = sorted(k for k in kb.EXTORTION_KEYWORDS if k in text)
            unexpected = user not in ctx.comms_broadcasters and not ctx.in_change_window(e.ts)
            if unexpected or len(hits) >= 2:
                sev = Severity.critical if (unexpected and hits) else Severity.high
                findings.append(make_finding(
                    PB, "comms_hijack", f"Suspicious {e.type} by {user}", sev, e.ts,
                    [user, e.asset or "comms"], [e.id],
                    f"Sender allow-listed={not unexpected}; extortion keywords={hits}; "
                    f"audience={e.attrs.get('audience', '?')}. Message text is attacker-controlled data.",
                    ["T1491"], facts={"user": user, "channel": e.asset, "sender_allowlisted": not unexpected,
                                      "keywords": hits,
                                      "untrusted_excerpt": str(e.attrs.get("text", ""))[:280]}))
    return findings
