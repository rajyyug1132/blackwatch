"""Binance pattern: internal signing service abused, EIP-7702 delegation,
multi-chain burst drain in minutes."""
from __future__ import annotations

from datetime import timedelta

from .. import knowledge as kb
from ..models import Event, Finding, Severity
from . import Context, make_finding

PB = "signer_abuse"


def detect(events: list[Event], ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    outflows: list[Event] = []

    for e in events:
        if e.source != "signer":
            continue

        if e.type == "policy_update" and not ctx.in_change_window(e.ts):
            findings.append(make_finding(
                PB, "policy_tamper", f"Signer policy changed by {e.actor}", Severity.high, e.ts,
                [e.actor or "", e.asset or ""], [e.id],
                f"Policy {e.attrs.get('policy_id')} changed outside a change window: {e.attrs.get('diff', '?')}",
                ["T1565"], facts={"actor": e.actor, "signer": e.asset, "policy_id": e.attrs.get("policy_id"),
                                  "untrusted_excerpt": str(e.attrs.get("diff", ""))[:200]}))

        if e.type != "sign_request" or e.attrs.get("decision") != "signed":
            continue
        tx_type = e.attrs.get("tx_type")
        dest = str(e.attrs.get("dest", ""))
        usd = float(e.attrs.get("value_usd", 0))
        chain = e.attrs.get("chain", "?")

        if tx_type == "eip7702_authorization":
            delegate = str(e.attrs.get("delegate", ""))
            if delegate not in ctx.delegate_allowlist:
                findings.append(make_finding(
                    PB, "delegation", f"EIP-7702 delegation to unapproved code on {chain}",
                    Severity.critical, e.ts, [e.asset or "", delegate, e.actor or ""], [e.id],
                    f"Hot wallet authorized code delegation to {delegate}. A single authorization can turn "
                    "a hot wallet into a sweeper (the Binance vector).", ["T1078", "T1657"],
                    facts={"actor": e.actor, "signer": e.asset, "delegate": delegate, "chain": chain}))
            continue

        if dest and dest not in ctx.signer_allowlist:
            outflows.append(e)
            if usd >= kb.SIGNER_SINGLE_TX_REVIEW_USD:
                findings.append(make_finding(
                    PB, "unlisted_destination", f"${usd:,.0f} to non-allowlisted {dest[:12]} on {chain}",
                    Severity.high, e.ts, [e.asset or "", dest], [e.id],
                    "Large signed transfer to a destination outside the allowlist.", ["T1657"],
                    facts={"actor": e.actor, "signer": e.asset, "dest": dest, "chain": chain, "value_usd": usd}))

    win = timedelta(minutes=kb.SIGNER_BURST_WINDOW_MIN)
    for i, e in enumerate(outflows):
        group = [x for x in outflows[i:] if x.ts - e.ts <= win]
        total = sum(float(x.attrs.get("value_usd", 0)) for x in group)
        chains = {x.attrs.get("chain") for x in group}
        if total >= kb.SIGNER_BURST_USD or len(chains) >= kb.SIGNER_MULTICHAIN_THRESHOLD:
            # extend to the whole campaign: keep absorbing outflows that arrive within the window
            group = [e]
            for x in outflows[i + 1:]:
                if x.ts - group[-1].ts <= win:
                    group.append(x)
            total = sum(float(x.attrs.get("value_usd", 0)) for x in group)
            chains = {x.attrs.get("chain") for x in group}
            mins = round((group[-1].ts - group[0].ts).total_seconds() / 60, 1)
            findings.append(make_finding(
                PB, "drain_burst", f"Hot-wallet drain: ${total:,.0f} across {len(chains)} chains",
                Severity.critical, group[-1].ts,
                sorted({x.asset or "" for x in group}) + sorted(c for c in chains if c)
                + sorted({x.actor or "" for x in group}) + sorted({str(x.attrs.get("dest", "")) for x in group}),
                [x.id for x in group],
                f"{len(group)} signed transfers to unlisted destinations over {mins} min. "
                "Binance lost ~$6.3B in ~20 min this way; trip the signing circuit breaker now.",
                ["T1657"], facts={"signers": sorted({x.asset for x in group if x.asset}),
                                  "actors": sorted({x.actor for x in group if x.actor}),
                                  "dest_addresses": sorted({str(x.attrs.get("dest")) for x in group}),
                                  "chains": sorted(c for c in chains if c), "total_usd": round(total, 2),
                                  "minutes": mins}))
            break
    return findings
