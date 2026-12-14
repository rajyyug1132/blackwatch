"""French-supermarket pattern: exposed refrigeration controllers, remote
defrost/setpoint commands from non-BMS sources, fleet-wide coordination."""
from __future__ import annotations

from datetime import timedelta

from .. import knowledge as kb
from ..models import Event, Finding, Severity
from . import Context, make_finding

PB = "ot_cold_chain"


def detect(events: list[Event], ctx: Context) -> list[Finding]:
    findings: list[Finding] = []

    # Posture: exposed or default-credential controllers
    for a in ctx.assets.values():
        if a.kind != "ot_controller":
            continue
        vendor = (a.vendor or "").lower()
        default_creds = bool(a.attrs.get("default_creds"))
        if a.internet_exposed or default_creds:
            sev = Severity.high if (a.internet_exposed and (default_creds or vendor in kb.OT_WATCHED_VENDORS)) else Severity.medium
            findings.append(make_finding(
                PB, "exposed_controller", f"Exposed controller {a.id} ({a.vendor} {a.product})", sev,
                a.attrs.get("last_scan_ts") or _first_ts(events), [a.id, a.site or ""], [a.id],
                f"internet_exposed={a.internet_exposed}, default_creds={default_creds}, vendor watched="
                f"{vendor in kb.OT_WATCHED_VENDORS}. Same controller families were hit in France.",
                ["T0883"], facts={"controller": a.id, "site": a.site, "default_creds": default_creds,
                                  "internet_exposed": a.internet_exposed, "vendor": a.vendor,
                                  "unit_class": a.attrs.get("unit_class", "freezer")}))

    # Runtime: dangerous commands from non-BMS sources / outside maintenance
    bad_cmds: list[Event] = []
    for e in events:
        if e.source == "ot" and e.type == "command" and e.attrs.get("command") in kb.OT_DANGEROUS_COMMANDS:
            src = str(e.attrs.get("src", ""))
            if src not in ctx.bms_sources and not ctx.in_change_window(e.ts):
                bad_cmds.append(e)
                findings.append(make_finding(
                    PB, "unauthorized_command",
                    f"{e.attrs.get('command')} on {e.asset} from {src}", Severity.high, e.ts,
                    [e.asset or "", e.site or "", src], [e.id],
                    f"Command {e.attrs.get('command')} (value={e.attrs.get('value')}) came from {src}, "
                    "not an allow-listed building-management source, outside a change window.",
                    ["T0855", "T0831"], facts={"controller": e.asset, "site": e.site, "src": src,
                                               "command": e.attrs.get("command"),
                                               "value": e.attrs.get("value")}))

        if e.source == "ot" and e.type == "temp_reading":
            unit = e.attrs.get("unit_class", "freezer")
            limit = kb.OT_TEMP_LIMITS.get(unit)
            temp = e.attrs.get("celsius")
            if limit is not None and temp is not None and float(temp) > limit:
                findings.append(make_finding(
                    PB, "temp_excursion", f"{unit} at {temp}C on {e.asset}",
                    Severity.high if float(temp) - limit > 10 else Severity.medium, e.ts,
                    [e.asset or "", e.site or ""], [e.id],
                    f"Product temperature {temp}C exceeds {unit} limit {limit}C. Stock may need quarantine.",
                    facts={"controller": e.asset, "site": e.site, "unit_class": unit,
                           "celsius": float(temp), "limit_c": limit}))

    # Fleet correlation: many sites hit in a short window = coordinated campaign
    win = timedelta(minutes=kb.OT_FLEET_WINDOW_MIN)
    for i, e in enumerate(bad_cmds):
        group = [x for x in bad_cmds[i:] if x.ts - e.ts <= win]
        sites = {x.site for x in group if x.site}
        if len(sites) >= kb.OT_FLEET_SITES_THRESHOLD:
            srcs = sorted({str(x.attrs.get("src")) for x in group})
            findings.append(make_finding(
                PB, "fleet_coordination",
                f"Coordinated OT tampering across {len(sites)} sites", Severity.critical, group[-1].ts,
                sorted(sites) + srcs, [x.id for x in group],
                f"{len(group)} unauthorized commands across {len(sites)} sites within "
                f"{kb.OT_FLEET_WINDOW_MIN} min from {srcs}. Matches the 11-12 Oct cold-chain campaign shape.",
                ["T0855", "T0831"], facts={"sites": sorted(sites), "srcs": srcs,
                                           "controllers": sorted({x.asset for x in group if x.asset})}))
            break
    return findings


def _first_ts(events: list[Event]):
    from datetime import datetime, timezone
    return events[0].ts if events else datetime.now(timezone.utc)
