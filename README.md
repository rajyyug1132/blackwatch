# BlackWatch

[![tests](https://github.com/rajyyug1132/blackwatch/actions/workflows/tests.yml/badge.svg)](https://github.com/rajyyug1132/blackwatch/actions/workflows/tests.yml)

**Live:** [SOC dashboard](https://rajyyug1132.github.io/blackwatch/dashboard.html) · [executive brief (Pass 1)](https://rajyyug1132.github.io/blackwatch/executive-brief.html) · [bundle JSON (Pass 0)](https://rajyyug1132.github.io/blackwatch/incidents.json) · [site](https://rajyyug1132.github.io/blackwatch/)

![BlackWatch architecture: Pass 0 deterministic CLI, Pass 1 Cowork skill, human gate](docs/architecture.png)

**Proof:**

- `pytest -q` → **61 passed**.
- **0 LLM SDK imports** in `rule_only`. A subprocess test runs a full scan with `GEMINI_API_KEY` set and asserts `google.genai` never loads.
- **17/17** bundle invariants pass via `blackwatch verify`.

A defense agent for the attacks of **Black October** (October 2026). It costs nothing extra to run.

- **Pass 0** is this Python CLI. It is fully deterministic and makes no LLM calls. It detects the four Black October attack chains, scores them, works out the blast radius and builds an ordered containment plan. Every action in that plan needs a named human to approve it.
- **Pass 1** is a Claude skill, `.claude/skills/blackwatch-triage`. It runs in Cowork or Claude Code on your existing plan. It links incidents using evidence only, re-checks the invariants, and writes a one-page executive brief.

### Pass 0 and Pass 1 outputs, side by side

| | Pass 0: deterministic CLI | Pass 1: Cowork triage |
|---|---|---|
| Produced by | `blackwatch demo` + `blackwatch report` | the `blackwatch-triage` skill, reading only the Pass 0 bundle |
| Files | [`docs/incidents.json`](docs/incidents.json) · [`docs/dashboard.html`](docs/dashboard.html) · [`docs/sample_report.md`](docs/sample_report.md) | [`docs/executive-brief.md`](docs/executive-brief.md) |
| What it adds | detection, banded scores, typed blast radius, 27 ordered actions, 17/17 invariants, 1 confirmed flow link, 1 shared IP | flags `legacy-erp` as possibly compromised (lateral SSH traffic confirmed, login pending auth logs), widens the shared-IP block to identity sign-in, raises 2 labeled hypotheses, flags that store controllers wait until step 2, and turns the 13 step-1 approvals into decisions by role |
| LLM calls | none | your Claude plan (no paid API key) |

## The four attack chains

| Black October incident | What happened | Playbook |
|---|---|---|
| **ASOS** (6 Oct) | An attacker posing as a trusted contact took over an employee account. They used it to reach Snowflake and sent an extortion push through the company's own app. | `identity_saas_exfil` |
| **French supermarkets** (11–12 Oct) | Danfoss, Copeland and Dixell refrigeration controllers were forced into defrost. Units rose to about 50 °C at hundreds of stores. | `ot_cold_chain` |
| **PHP2Shell** (21 Oct) | CVE-2026-109618 and CVE-2026-109619 allow unauthenticated RCE. Fixed in 8.5.12, 8.4.27, 8.3.36 and 8.2.35. | `php2shell` |
| **Binance** (29 Oct) | The internal signing service and EIP-7702 were abused. About $6.3B was drained across 10 chains, mostly within about 20 minutes. | `signer_abuse` |

## How it works

```
events.jsonl + assets.json + policy.json
   │
   ▼  Pass 0: deterministic, no LLM, same input gives the same output
detectors ─► correlate ─► score ─► typed blast radius ─► containment planner ─► cross-incident evidence
   │                                                                              (shared indicators, flows)
   ▼
blackwatch report --json incidents.json --html reports/dashboard.html
   │                    │                       └─ self-contained SOC dashboard (no JS build, no CDN)
   │                    └─ bundle with invariant results embedded
   ▼  Pass 1: Claude skill (Cowork / Claude Code)
blackwatch verify → link incidents (evidence only) → reports/executive_brief.md
   │
   ▼  Humans
actions approve --step 1 --by <name> → execute (hard deps enforced) → hash-chained audit log
```

### Scoring

The score is called `corroboration`. It measures how much of the attack chain was observed. It is not a probability.

- **Stage coverage:** stages matched divided by the stages that detector can see.
- **Match level:** one of four levels, each with its own score range. The ranges never overlap, so a weakness found on paper can never score as high as an active breach.

| Match level | Score range |
|---|---|
| `posture` (weakness only, no attack seen) | 0–0.30 |
| `single_signal` | 0.35–0.55 |
| `multi_stage` | 0.60–0.80 |
| `confirmed_impact` | 0.85–1.0 |

### Containment ordering

Each proposed action carries a `priority` (its step number), a `tier` (1 contain, 2 eradicate, 3 recover) and two kinds of ordering:

- **`depends_on` (hard):** `execute` refuses to run until these prerequisites have run. The only way past is `--by <name> --reason "..."`, which is recorded in the audit log as an `order_override`.
- **`recommended_after` (soft):** advisory only and never blocks anything. Store staff dispatch and stock quarantine use this, because people and food safety shouldn't wait on IT approvals.

The required sequences are:

| Playbook | Sequence |
|---|---|
| `signer_abuse` | `pause_signing` (freeze outbound, keep only the isolated `eip7702_zero_addr_revocation` lane open) plus `notify_issuers_for_freeze` (no dependency) → in parallel: `disable_service_account`, `revoke_delegation` (zero-address authorization on every chain in the blast radius, external relayer pays gas, post-check `eth_getCode == 0x`; never waits on the policy restore), `restore_signer_policy` (`allowlist_enforced=true`) → `audit_revoke_token_allowances` (after revocation), `rotate_signer_credentials` |
| `php2shell` (active) | `isolate_host`, `block_ip`, `waf_virtual_patch` (run in parallel) → `rotate_app_secrets`, `patch_php` (a host that ran a shell is rebuilt from a clean image, never patched in place), or `upgrade_runtime_branch` if the branch is end-of-life |
| `php2shell` (EOL, weakness only) | `segment_host`, `waf_virtual_patch` → `upgrade_runtime_branch` (hard-gated on segmentation) |
| `ot_cold_chain` | `block_ip` → `restore_safe_setpoints` (cancel the continuous defrost, set -18 °C) → `set_controller_local_only` → `dispatch_site_staff` and `quarantine_stock` (advisory order) → `reset_controller_credentials` (default-password controllers first) |

Identical actions across many assets are batched into one approval item. The demo queue is 27 items, down from 36, and 15 have no blockers at the start.

## Quickstart

```bash
pip install -e ".[api,dev]"
python -m blackwatch demo
python -m blackwatch report --json incidents.json --html reports/dashboard.html
python -m blackwatch verify incidents.json

python -m blackwatch actions list --ready
python -m blackwatch actions approve --step 1 --by <your-name>
python -m blackwatch actions execute <id>
python -m blackwatch actions execute <id> --by <your-name> --reason "why order is skipped"   # override, audited
python -m blackwatch audit verify
```

The demo replays all four attack chains against a fictional retailer, Kestrel Mart. It also includes benign look-alikes (a scheduled defrost, a policy change inside the maintenance window, a marketing push) and must not alert on them. It records two network flows from `web-01` to `legacy-erp`:

- **06:00, port 443:** normal traffic. This shows reachability only.
- **13:15, port 22:** six minutes after the webshell. This confirms the attacker moved laterally.

## Pass 1 in Cowork or Claude Code

The skill lives at `.claude/skills/blackwatch-triage/SKILL.md`. Claude Code picks it up from the repo automatically, and you can save it as a skill in Cowork. Ask "triage the BlackWatch bundle" and it will:

1. Run `blackwatch verify`. If any invariant fails, it stops.
2. Link incidents. It reports confirmed flows, then shared indicators (the demo's 185.220.101.47 shows up in both the account takeover and the refrigeration attack), then hypotheses, each labeled as such.
3. Draft the step-1 commands for a human to run. It never approves anything itself.
4. Write `reports/executive_brief.md`.

## Invariants (`invariants.py`)

These are checked on every bundle, by `blackwatch verify` and by the test suite:

- Posture scores sit strictly below active breaches, and posture incidents get the verdict `needs_info`.
- Hard dependencies always come at an earlier step. Step-1 actions are never blocked.
- The required containment orders hold.
- Soft ordering never blocks anything.
- The WAF patch runs in parallel with host isolation.
- Compromised service accounts are disabled and attacker IPs are blocked.
- End-of-life runtimes are never `patch_php`ed in place.
- The blast radius is a full union, never truncated.
- There is one approval item per incident and action.
- The signer freeze keeps the isolated EIP-7702 revocation lane open.
- Revocation covers every chain in the blast radius with a zero-address target, an external gas payer and an `eth_getCode == 0x` post-check.
- Revocation runs in parallel with disabling the service account and never waits on the policy restore.
- The token-allowance audit follows revocation.
- An end-of-life runtime upgrade is gated on segmentation.
- A host that ran an attacker shell is rebuilt, not patched in place.
- Confirmed links have flow evidence behind them.

## Plug in real data

Each event is one JSON line: `{"ts", "source", "type", "actor", "asset", "site", "attrs"}`. The sources are `idp`, `warehouse`, `comms`, `ot`, `web`, `edr`, `signer` and `net` (flows with `src_host`, `dst_host` and `dst_port`).

`policy.json` holds your baselines: allow-listed broadcasters, BMS command sources, the signer allowlist, approved EIP-7702 delegates, change windows and `safe_setpoints_c` for each unit class.

For real response, subclass `actions.Adapter`. The adapters that ship with it only log what they would do.

## Optional Gemini

`pip install -e ".[gemini]"`, then `blackwatch demo --llm gemini`.

- **Off by default:** nothing calls Gemini unless you ask, even if `GEMINI_API_KEY` is set.
- **Additive only:** its proposals queue after the deterministic plan. They never gate it, and the rule-based verdict still stands.

## Tests

`pytest -q` covers:

- each of the six fixes;
- the v0.2.1 EIP-7702 patch: the open revocation lane, 5-chain zero-address revocation running in parallel with the account disable, the step-3 allowance audit, revoke executing right after the freeze, the EOL upgrade gate, and rebuild-not-patch for shell hosts;
- exact containment sequences, including that execution is blocked until hard dependencies run, soft ordering never blocks, and overrides need a named human and a reason;
- each invariant catching a deliberately planted regression;
- confirmed versus baseline-only links (removing the 13:15 flow means no confirmed link);
- rule-only mode never loading the Gemini SDK;
- identical bundles across two runs;
- HTML escaping of a planted `<script>` payload;
- the skill's frontmatter.

## Limits

- **Thresholds:** they are starting points. Tune them on your own baseline.
- **Coverage:** the detectors encode the Black October patterns, not every possible attack.
- **PHP follow-up:** CVE-2026-115560 is flagged for manual review against your vendor's advisory.
