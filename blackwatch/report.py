"""Markdown incident report (for tickets, chat, PR descriptions). Built from the bundle."""
from __future__ import annotations

ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}


def render(b: dict) -> str:
    s = b["summary"]
    by_id = {a["id"]: a for a in b["actions"]}
    inv = b["invariants"]
    L = ["# BlackWatch incident report", f"_Generated {b['generated_at']} · mode `{b['mode']}`_", "",
         f"**{s['incidents']} incidents** ({s['by_severity']['critical']} critical). "
         f"**{s['actions_total']} actions** queued, {s['actions_ready']} ready now, "
         f"{s['actions_step1_pending']} step-1 pending. Invariants "
         f"{sum(x['ok'] for x in inv)}/{len(inv)} pass.", "",
         "| Sev | Incident | Level | Corroboration | Coverage | Verdict | Window |", "|---|---|---|---|---|---|---|"]
    for i in b["incidents"]:
        sc = i["scoring"]
        L.append(f"| {ICON[i['severity']]} {i['severity']} | `{i['id']}` {i['title']} | {sc['rule_match_level']} | "
                 f"{sc['corroboration']:.2f} | {sc['stages_matched']}/{sc['total_stages']} | {i['verdict']} | "
                 f"{i['span_minutes']} min |")
    ci = b["cross_incident"]
    if ci["links"] or ci["shared_indicators"]:
        L += ["", "## Cross-incident evidence", ""]
        for l in ci["links"]:
            L.append(f"- **{l['status']}** flow `{l['src']}` → `{l['dst']}` (ports {', '.join(l['ports'])}): "
                     f"{l['from_incident']} → {l['to_incident']}")
        for x in ci["shared_indicators"]:
            L.append(f"- shared {x['type'][:-1]} `{x['indicator']}` in {', '.join(x['incidents'])}")
    for i in b["incidents"]:
        L += ["", f"## {ICON[i['severity']]} {i['title']}", f"`{i['id']}` · {i['summary']}", ""]
        L.append("**Blast radius:** " + "; ".join(f"{k}: {', '.join(v)}" for k, v in i["blast_radius"].items()))
        L += ["", "| step | id | action | targets | hard deps | advisory after | status |",
              "|---|---|---|---|---|---|---|"]
        for a in [a for a in b["actions"] if a["incident_id"] == i["id"]]:
            hard = ", ".join(by_id[d]["action"] for d in a["depends_on"] if d in by_id) or "-"
            soft = ", ".join(by_id[d]["action"] for d in a["recommended_after"] if d in by_id) or "-"
            L.append(f"| {a['priority']} | `{a['id']}` | {a['action']} | {', '.join(a['targets'])} | {hard} | "
                     f"{soft} | {a['status']}{' · ready' if a['ready'] else ''} |")
    L += ["", "## Invariants", ""] + [f"- {'✅' if x['ok'] else '❌'} {x['name']}" + (f" — {x['detail']}" if not x['ok'] else "")
                                       for x in inv]
    return "\n".join(L) + "\n"
