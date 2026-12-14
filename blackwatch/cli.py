"""blackwatch CLI (deterministic rule_only by default; no LLM calls unless --llm gemini).

  blackwatch demo                                    generate demo data, scan, write report
  blackwatch scan --events F --assets F [--policy F] [--llm none|gemini]
  blackwatch report --json incidents.json --html reports/dashboard.html [--md report.md]
  blackwatch verify incidents.json                   re-check invariants from a bundle
  blackwatch incidents
  blackwatch actions list [--ready]
  blackwatch actions approve <id> --by <name>
  blackwatch actions approve --step 1 --by <name>    one-command step-1 batch approval
  blackwatch actions reject <id> --by <name>
  blackwatch actions execute <id> [--by <name> --reason "<why>"]   (override only if hard deps unmet)
  blackwatch audit verify
  blackwatch serve [--port 8088]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import bundle as bundle_mod, dashboard, demo as demo_mod, invariants, report as report_mod
from .agent import DEFAULT_MODEL
from .pipeline import BlackWatch, load_assets, load_events, load_policy


def _scan(bw: BlackWatch, ev, assets, policy, llm: str, model: str, md: str | None) -> None:
    a = load_assets(assets)
    ctx = load_policy(policy, a)
    print("BlackWatch scan")
    incs = bw.scan(load_events(ev), a, ctx, llm=llm, model=model)
    b = bundle_mod.build(bw)
    if md:
        Path(md).write_text(report_mod.render(b))
    print()
    for i in incs:
        sc = i.scoring
        print(f"  {i.severity.value.upper():8} {i.id}  {sc['corroboration']:.2f} {sc['rule_match_level']:16} "
              f"{i.title[:60]}")
    s = b["summary"]
    inv = b["invariants"]
    print(f"\n  {s['actions_total']} actions ({s['actions_ready']} ready, {s['actions_step1_pending']} step-1 pending) · "
          f"{s['confirmed_links']} confirmed link(s) · invariants {sum(x['ok'] for x in inv)}/{len(inv)}")
    if md:
        print(f"  Report: {md}")


def _write_report(bw: BlackWatch, json_out: str | None, html_out: str | None, md_out: str | None) -> dict:
    b = bundle_mod.build(bw)
    for path, content in ((json_out, lambda: json.dumps(b, indent=2)),
                          (html_out, lambda: dashboard.render(b)),
                          (md_out, lambda: report_mod.render(b))):
        if path:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text(content())
            print(f"wrote {path}")
    return b


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="blackwatch", description="Black October defense agent (deterministic)")
    ap.add_argument("--state", default=os.getenv("BLACKWATCH_STATE", ".blackwatch"))
    sub = ap.add_subparsers(dest="cmd", required=True)

    for name in ("demo", "scan"):
        p = sub.add_parser(name)
        if name == "scan":
            p.add_argument("--events", required=True)
            p.add_argument("--assets", required=True)
            p.add_argument("--policy")
        p.add_argument("--llm", choices=["none", "gemini"], default="none",
                       help="none (default): deterministic rule_only. gemini: opt-in, needs blackwatch[gemini]")
        p.add_argument("--no-llm", action="store_true", help=argparse.SUPPRESS)  # legacy alias, default anyway
        p.add_argument("--model", default=DEFAULT_MODEL)
        p.add_argument("--report", default="blackwatch_report.md", help="markdown report path ('' to skip)")

    r = sub.add_parser("report")
    r.add_argument("--json", dest="json_out")
    r.add_argument("--html", dest="html_out")
    r.add_argument("--md", dest="md_out")

    v = sub.add_parser("verify")
    v.add_argument("bundle")

    sub.add_parser("incidents")

    a = sub.add_parser("actions")
    a.add_argument("op", choices=["list", "approve", "reject", "execute"])
    a.add_argument("id", nargs="?")
    a.add_argument("--by")
    a.add_argument("--reason")
    a.add_argument("--step", type=int)
    a.add_argument("--ready", action="store_true")

    au = sub.add_parser("audit")
    au.add_argument("op", choices=["verify"])

    sv = sub.add_parser("serve")
    sv.add_argument("--port", type=int, default=8088)

    args = ap.parse_args(argv)

    if args.cmd == "verify":  # works on a bundle alone, no state needed
        b = json.loads(Path(args.bundle).read_text())
        res = invariants.check(b)
        for x in res:
            print(f"{'PASS' if x['ok'] else 'FAIL'}  {x['name']}" + ("" if x["ok"] else f"  {x['detail']}"))
        stored = {x["name"]: x["ok"] for x in b.get("invariants", [])}
        drift = [x["name"] for x in res if x["name"] in stored and stored[x["name"]] != x["ok"]]
        if drift:
            print(f"DRIFT: bundle-recorded results differ for {drift}")
        return 0 if all(x["ok"] for x in res) and not drift else 1

    bw = BlackWatch(args.state)

    if args.cmd in ("demo", "scan"):
        llm = "none" if args.no_llm else args.llm
        if args.cmd == "demo":
            out = demo_mod.write(Path(args.state) / "demo")
            _scan(bw, out / "events.jsonl", out / "assets.json", out / "policy.json", llm, args.model, args.report or None)
        else:
            _scan(bw, args.events, args.assets, args.policy, llm, args.model, args.report or None)
    elif args.cmd == "report":
        if not (args.json_out or args.html_out or args.md_out):
            ap.error("give at least one of --json / --html / --md")
        if not bw.incidents:
            print("no scan state found; run `blackwatch scan` or `blackwatch demo` first", file=sys.stderr)
            return 2
        _write_report(bw, args.json_out, args.html_out, args.md_out)
    elif args.cmd == "incidents":
        for i in bw.incidents:
            print(f"{i.severity.value.upper():8} {i.id} {i.scoring.get('corroboration')} {i.title}")
    elif args.cmd == "actions":
        desk = bw.desk
        try:
            if args.op == "list":
                items = desk.ready() if args.ready else list(desk.proposals.values())
                for p in sorted(items, key=lambda p: (p.incident_id, p.priority, p.action)):
                    blk = desk.blocking(p)
                    flag = "READY  " if not blk and p.status.value in ("proposed", "approved") else "blocked" if blk else "       "
                    print(f"{p.id}  step {p.priority}  {flag}  {p.status.value:9} {p.action:26} -> "
                          f"{', '.join(p.targets)[:48]:48} ({p.incident_id})")
                return 0
            if args.op == "approve" and args.step is not None:
                if args.id:
                    ap.error("use either <id> or --step, not both")
                batch = desk.approve_step(args.step, args.by or "")
                bw.save()
                print(f"approved {len(batch)} step-{args.step} action(s) as {args.by}: "
                      + ", ".join(f"{p.id}:{p.action}" for p in batch))
                return 0
            if not args.id:
                ap.error("action id required")
            if args.op in ("approve", "reject"):
                p = desk.decide(args.id, args.by or "", args.op == "approve")
            else:
                p = desk.execute(args.id, override_by=args.by, override_reason=args.reason)
        except (PermissionError, ValueError, KeyError) as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 2
        bw.save()
        print(f"{p.id} {p.status.value} {p.result or ''}" + (f" [order override by {p.override['by']}]" if p.override else ""))
    elif args.cmd == "audit":
        ok = bw.audit.verify()
        print("audit chain OK" if ok else "AUDIT CHAIN BROKEN")
        return 0 if ok else 1
    elif args.cmd == "serve":
        import uvicorn
        from .api import create_app
        uvicorn.run(create_app(bw), host="127.0.0.1", port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
