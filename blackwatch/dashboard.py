"""Self-contained SOC dashboard (one HTML file, no JS build, no CDN, no network).

Rendered server-side from the bundle with every value HTML-escaped: log text in
this product is attacker-controlled (the ASOS-style push note is literally a
ransom message), so nothing from the bundle is ever emitted as raw markup.
Severity uses the status palette and always pairs color with a text label.
"""
from __future__ import annotations

import json
from html import escape

SEV = {"critical": ("#dc3c3d", "Critical"), "high": ("#f18a59", "High"),
       "medium": ("#fbb315", "Medium"), "low": ("#9c9c9c", "Low")}
LEVEL_LABEL = {"posture": "Posture only", "single_signal": "Single signal",
               "multi_stage": "Multi-stage", "confirmed_impact": "Confirmed impact"}

CSS = """
:root{color-scheme:light;--page:#f9f9f9;--surface:#fff;--ink:#191919;--ink2:#666;--grid:#e7e7e7;
--axis:#c2c2c2;--ring:rgba(11,11,11,.10);--accent:#257de0;--ok:#006c10;--bad:#dc3c3d;--chip:#f1f1f1;
--untrusted:#fff6e5}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--page:#0b0b0b;--surface:#191919;--ink:#efefef;
--ink2:#9c9c9c;--grid:#303030;--axis:#474747;--ring:rgba(255,255,255,.10);--accent:#338ced;--ok:#53c556;
--chip:#262626;--untrusted:#2a2310}}
*{box-sizing:border-box}body{margin:0;background:var(--page);color:var(--ink);
font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1200px;margin:0 auto;padding:24px 20px 48px}
h1{font-size:20px;margin:0}h2{font-size:15px;margin:28px 0 10px}h3{font-size:14px;margin:0}
.sub{color:var(--ink2);font-size:12px}.row{display:flex;gap:12px;flex-wrap:wrap;align-items:center}
.card{background:var(--surface);border:1px solid var(--ring);border-radius:10px;padding:14px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:16px}
.kpi .v{font-size:26px;font-weight:600}.kpi .l{color:var(--ink2);font-size:12px}
table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;color:var(--ink2);font-weight:500;
border-bottom:1px solid var(--axis);padding:6px 8px}td{border-bottom:1px solid var(--grid);padding:7px 8px;
vertical-align:top}td.num{font-variant-numeric:tabular-nums;text-align:right}
.sev{display:inline-flex;align-items:center;gap:6px;font-weight:600}.dot{width:10px;height:10px;border-radius:50%;
display:inline-block}.badge{display:inline-block;padding:1px 8px;border-radius:999px;border:1px solid var(--ring);
font-size:12px;background:var(--chip)}
.meter{position:relative;width:110px;height:8px;background:var(--grid);border-radius:4px;display:inline-block;
vertical-align:middle;margin-right:6px}.meter>i{position:absolute;left:0;top:0;bottom:0;border-radius:4px;
background:var(--accent)}
.chip{display:inline-block;padding:2px 8px;margin:2px 4px 2px 0;border-radius:6px;background:var(--chip);
font-size:12px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.stage{display:inline-block;padding:2px 8px;margin:2px 4px 2px 0;border-radius:6px;font-size:12px;
border:1px solid var(--axis)}.stage.hit{background:var(--ink);color:var(--surface);border-color:var(--ink)}
.stage.miss{border-style:dashed;color:var(--ink2)}
details.inc{margin-top:12px}details.inc>summary{cursor:pointer;list-style:none}
details.inc>summary::-webkit-details-marker{display:none}
.lanes{display:grid;grid-auto-flow:column;grid-auto-columns:minmax(210px,1fr);gap:10px;overflow-x:auto;
padding-bottom:4px;margin-top:8px}.lane h4{margin:0 0 6px;font-size:12px;color:var(--ink2);font-weight:600}
.act{border:1px solid var(--ring);border-radius:8px;padding:8px;margin-bottom:8px;background:var(--surface)}
.act b{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.act .meta{color:var(--ink2);font-size:11px;margin-top:4px}.dep{font-size:11px;margin-top:3px}
.dep.hard{color:var(--ink)}.dep.soft{color:var(--ink2);font-style:italic}
.ready{color:var(--ok);font-weight:600}.blocked{color:var(--ink2)}
.untrusted{background:var(--untrusted);border-left:3px solid #f18a59;padding:6px 8px;margin-top:4px;
font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;white-space:pre-wrap;word-break:break-word}
.ok{color:var(--ok);font-weight:600}.fail{color:var(--bad);font-weight:600}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:12px}
footer{margin-top:28px;color:var(--ink2);font-size:12px}code{font-size:12px}
"""


def e(x) -> str:
    return escape("" if x is None else str(x), quote=True)


def sev_pill(s: str) -> str:
    color, label = SEV.get(s, SEV["low"])
    return f'<span class="sev"><span class="dot" style="background:{color}" aria-hidden="true"></span>{e(label)}</span>'


def meter(v: float | None, level: str) -> str:
    v = float(v or 0)
    return (f'<span class="meter" title="corroboration {v:.2f} · {e(LEVEL_LABEL.get(level, level))}">'
            f'<i style="width:{max(2, round(v * 100))}%"></i></span>{v:.2f}')


def render(b: dict) -> str:
    s = b["summary"]
    inv = b.get("invariants", [])
    inv_ok = sum(1 for x in inv if x["ok"])
    acts = b["actions"]
    by_id = {a["id"]: a for a in acts}
    out: list[str] = []
    w = out.append
    w('<!doctype html><html lang="en"><head><meta charset="utf-8">'
      '<meta name="viewport" content="width=device-width,initial-scale=1">'
      f'<title>BlackWatch SOC · {e(b["generated_at"])}</title><style>{CSS}</style></head><body><main>')
    w(f'<div class="row" style="justify-content:space-between"><div><h1>BlackWatch SOC</h1>'
      f'<div class="sub">Black October defense · generated {e(b["generated_at"])} · mode '
      f'<span class="badge">{e(b["mode"])}</span></div></div>'
      f'<div class="{"ok" if inv_ok == len(inv) else "fail"}">Invariants {inv_ok}/{len(inv)} '
      f'{"pass" if inv_ok == len(inv) else "FAIL"}</div></div>')

    kpis = [(s["incidents"], f'incidents · {s["by_severity"]["critical"]} critical'),
            (s["actions_total"], "actions in queue (fleet-batched)"),
            (s["actions_ready"], "ready now (no hard blockers)"),
            (s["actions_step1_pending"], "step-1 awaiting approval"),
            (s["confirmed_links"], "confirmed cross-incident links")]
    w('<div class="kpis">' + "".join(f'<div class="card kpi"><div class="v">{e(v)}</div>'
                                    f'<div class="l">{e(l)}</div></div>' for v, l in kpis) + "</div>")

    # incident table
    w('<h2>Incidents</h2><div class="card"><table><thead><tr><th>Severity</th><th>Incident</th>'
      '<th>Black October analogue</th><th>Match level</th><th>Corroboration</th><th>Coverage</th>'
      '<th>Verdict</th><th class="num">Attack window</th></tr></thead><tbody>')
    for i in b["incidents"]:
        sc = i["scoring"]
        w(f'<tr><td>{sev_pill(i["severity"])}</td><td><a href="#{e(i["id"])}">{e(i["title"])}</a>'
          f'<div class="sub">{e(i["id"])}</div></td><td>{e(i["black_october_ref"])}</td>'
          f'<td>{e(LEVEL_LABEL.get(sc["rule_match_level"]))}</td><td>{meter(sc["corroboration"], sc["rule_match_level"])}</td>'
          f'<td class="num">{e(sc["stages_matched"])}/{e(sc["total_stages"])}</td><td>{e(i["verdict"])}</td>'
          f'<td class="num">{e(i["span_minutes"])} min</td></tr>')
    w("</tbody></table></div>")

    # cross-incident
    ci = b.get("cross_incident", {})
    w('<h2>Cross-incident evidence</h2><div class="grid2"><div class="card"><h3>Network links</h3>')
    if ci.get("links"):
        w('<table><thead><tr><th>Status</th><th>Path</th><th>Ports</th><th>Evidence</th></tr></thead><tbody>')
        for l in ci["links"]:
            cls = "fail" if l["status"] == "confirmed" else "sub"
            w(f'<tr><td class="{cls}">{e(l["status"])}</td><td><span class="chip">{e(l["src"])}</span> → '
              f'<span class="chip">{e(l["dst"])}</span><div class="sub">{e(l["from_incident"])} → '
              f'{e(l["to_incident"])}</div></td><td>{e(", ".join(l["ports"]))}</td>'
              f'<td class="sub">{e(", ".join(l["confirming_events"] or l["baseline_events"]))}</td></tr>')
        w("</tbody></table>")
    else:
        w('<p class="sub">No flow evidence between incidents.</p>')
    w('</div><div class="card"><h3>Shared indicators</h3>')
    if ci.get("shared_indicators"):
        w('<table><thead><tr><th>Indicator</th><th>Type</th><th>Incidents</th></tr></thead><tbody>')
        for x in ci["shared_indicators"]:
            w(f'<tr><td><span class="chip">{e(x["indicator"])}</span></td><td>{e(x["type"])}</td>'
              f'<td class="sub">{e(", ".join(x["incidents"]))}</td></tr>')
        w("</tbody></table>")
    else:
        w('<p class="sub">None.</p>')
    w("</div></div>")

    # incident detail
    w("<h2>Containment plans</h2>")
    for i in b["incidents"]:
        sc = i["scoring"]
        mine = [a for a in acts if a["incident_id"] == i["id"]]
        steps = sorted({a["priority"] for a in mine})
        w(f'<details class="inc card" id="{e(i["id"])}" {"open" if i["severity"] == "critical" else ""}>'
          f'<summary><div class="row">{sev_pill(i["severity"])}<h3>{e(i["title"])}</h3></div>'
          f'<div class="sub">{e(i["id"])} · {e(i["playbook"])} · {e(i["first_seen"])} → {e(i["last_seen"])}'
          f' · {e(i["summary"])}</div></summary>')
        w('<div style="margin-top:10px"><span class="sub">Kill chain: </span>'
          + "".join(f'<span class="stage hit">{e(x)}</span>' for x in sc["matched_stages"])
          + "".join(f'<span class="stage miss">{e(x)}</span>' for x in sc["missing_stages"]) + "</div>")
        w('<div style="margin-top:8px"><span class="sub">Blast radius: </span>'
          + " ".join(f'<span class="sub">{e(k)}</span> ' + "".join(f'<span class="chip">{e(v)}</span>' for v in vs)
                     for k, vs in i["blast_radius"].items()) + "</div>")
        if mine:
            w('<div class="lanes">')
            for st in steps:
                w(f'<div class="lane"><h4>Step {e(st)}</h4>')
                for a in [a for a in mine if a["priority"] == st]:
                    hard = [by_id[d]["action"] for d in a["depends_on"] if d in by_id]
                    soft = [by_id[d]["action"] for d in a["recommended_after"] if d in by_id]
                    state = ('<span class="ready">ready</span>' if a["ready"] and a["status"] in ("proposed", "approved")
                             else f'<span class="blocked">{e(a["status"])}</span>')
                    w(f'<div class="act"><b>{e(a["action"])}</b> · {state}<div>'
                      + "".join(f'<span class="chip">{e(t)}</span>' for t in a["targets"]) + "</div>"
                      f'<div class="meta">{e(a["id"])} · risk {e(a["risk"])} · tier {e(a["tier"])} · '
                      f'{"reversible" if a["reversible"] else "not reversible"} · {e(a["status"])}</div>'
                      + (f'<div class="dep hard">needs: {e(", ".join(hard))}</div>' if hard else "")
                      + (f'<div class="dep soft">after (advisory): {e(", ".join(soft))}</div>' if soft else "")
                      + (f'<div class="meta">params: {e(json.dumps(a["params"]))}</div>' if a["params"] else "")
                      + "</div>")
                w("</div>")
            w("</div>")
        w('<details style="margin-top:8px"><summary class="sub">Findings ('
          f'{len(i["findings"])})</summary><table><tbody>')
        for f in i["findings"]:
            ex = f["facts"].get("untrusted_excerpt")
            w(f'<tr><td class="sub" style="white-space:nowrap">{e(f["ts"][11:16])}</td><td>{sev_pill(f["severity"])}</td>'
              f'<td><b>{e(f["stage"])}</b> · {e(f["title"])}<div class="sub">{e(f["summary"])}</div>'
              + (f'<div class="untrusted" title="attacker-controlled text, shown escaped">UNTRUSTED · {e(ex)}</div>'
                 if ex else "") + "</td></tr>")
        w("</tbody></table></details></details>")

    w('<h2>Invariants</h2><div class="card"><table><thead><tr><th>Check</th><th>Result</th><th>Detail</th></tr>'
      '</thead><tbody>')
    for x in inv:
        w(f'<tr><td>{e(x["name"])}</td><td class="{"ok" if x["ok"] else "fail"}">{"✓ pass" if x["ok"] else "✗ FAIL"}'
          f'</td><td class="sub">{e(x["detail"])}</td></tr>')
    w("</tbody></table></div>")
    w('<footer>Approve step 1: <code>blackwatch actions approve --step 1 --by &lt;name&gt;</code> · execute: '
      '<code>blackwatch actions execute &lt;id&gt;</code> · out-of-order execute needs '
      '<code>--by &lt;name&gt; --reason "&lt;why&gt;"</code>. Agents can propose, never approve.</footer>')
    w("</main></body></html>")
    return "".join(out)
