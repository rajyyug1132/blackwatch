# BlackWatch incident report
_Generated 2026-12-14T17:14:15+00:00 · mode `rule_only`_

**5 incidents** (4 critical). **27 actions** queued, 15 ready now, 13 step-1 pending. Invariants 17/17 pass.

| Sev | Incident | Level | Corroboration | Coverage | Verdict | Window |
|---|---|---|---|---|---|---|
| 🔴 critical | `inc_5930fab8` Identity takeover -> SaaS exfil -> comms hijack: Suspicious push_broadcast by priya.n | confirmed_impact | 1.00 | 4/4 | true_positive | 82.0 min |
| 🔴 critical | `inc_45c2c586` PHP2Shell patch gap and web-worker RCE: php-fpm spawned sh on web-01 | confirmed_impact | 1.00 | 3/3 | true_positive | 3.0 min |
| 🔴 critical | `inc_f2414d70` Signing-service abuse / hot-wallet drain: Hot-wallet drain: $41,148,445 across 5 chains | confirmed_impact | 1.00 | 4/4 | true_positive | 20.3 min |
| 🔴 critical | `inc_8b7094ab` OT controller tampering (cold chain): Coordinated OT tampering across 6 sites | confirmed_impact | 1.00 | 4/4 | true_positive | 85.0 min |
| 🟠 high | `inc_9790c6e0` [posture] PHP2Shell patch gap and web-worker RCE: legacy-erp runs PHP 7.4.33 (eol) | posture | 0.10 | 1/3 | needs_info | 0.0 min |

## Cross-incident evidence

- **confirmed** flow `web-01` → `legacy-erp` (ports 22, 443): inc_45c2c586 → inc_9790c6e0
- shared ip `185.220.101.47` in inc_5930fab8, inc_8b7094ab

## 🔴 Identity takeover -> SaaS exfil -> comms hijack: Suspicious push_broadcast by priya.n
`inc_5930fab8` · 4/4 detector stages matched (account_takeover_setup, anomalous_login, bulk_exfil, comms_hijack); level confirmed_impact.

**Blast radius:** identities: priya.n; hosts: push-svc, wh-snowflake; ips: 185.220.101.47

| step | id | action | targets | hard deps | advisory after | status |
|---|---|---|---|---|---|---|
| 1 | `act_86264be1` | block_external_stage | wh-snowflake | - | - | proposed · ready |
| 1 | `act_87e390d6` | disable_account | priya.n | - | - | proposed · ready |
| 1 | `act_a2a78253` | lock_comms_channel | push-svc | - | - | proposed · ready |
| 1 | `act_4b9f657c` | notify_dpo | organization | - | - | proposed · ready |
| 1 | `act_df5e7be3` | revoke_sessions | priya.n | - | - | proposed · ready |
| 2 | `act_cfb6938a` | rotate_saas_credentials | wh-snowflake | revoke_sessions, disable_account | - | proposed |

## 🔴 PHP2Shell patch gap and web-worker RCE: php-fpm spawned sh on web-01
`inc_45c2c586` · 3/3 detector stages matched (patch_gap, exploit_attempts, webshell_execution); level confirmed_impact.

**Blast radius:** identities: www-data; hosts: web-01; ips: 45.155.205.233

| step | id | action | targets | hard deps | advisory after | status |
|---|---|---|---|---|---|---|
| 1 | `act_dc2ef5b9` | block_ip | 45.155.205.233 | - | - | proposed · ready |
| 1 | `act_c9ff3b0b` | isolate_host | web-01 | - | - | proposed · ready |
| 1 | `act_46a960c2` | waf_virtual_patch | web-01 | - | - | proposed · ready |
| 2 | `act_d5acb481` | patch_php | web-01 | isolate_host, block_ip | - | proposed |
| 2 | `act_922cd7d3` | rotate_app_secrets | web-01 | isolate_host, block_ip | - | proposed |

## 🔴 Signing-service abuse / hot-wallet drain: Hot-wallet drain: $41,148,445 across 5 chains
`inc_f2414d70` · 4/4 detector stages matched (policy_tamper, delegation, unlisted_destination, drain_burst); level confirmed_impact.

**Blast radius:** identities: svc-ci-deployer; hosts: hot-signer; addresses: 0x9f2c7b1e44d0a6c3f1e8b2d5a7c90e13f6b4d821, 0xdead00000000000000000000000000000000beef; chains: arb, base, bsc, eth, polygon

| step | id | action | targets | hard deps | advisory after | status |
|---|---|---|---|---|---|---|
| 1 | `act_287d8960` | notify_issuers_for_freeze | 0x9f2c7b1e44d0a6c3f1e8b2d5a7c90e13f6b4d821 | - | - | proposed · ready |
| 1 | `act_cbbab42f` | pause_signing | hot-signer | - | - | proposed · ready |
| 2 | `act_eb49882a` | disable_service_account | svc-ci-deployer | pause_signing | - | proposed |
| 2 | `act_d8629029` | restore_signer_policy | hot-signer | pause_signing | - | proposed |
| 2 | `act_34e27b18` | revoke_delegation | hot-signer | pause_signing | - | proposed |
| 3 | `act_9191a873` | audit_revoke_token_allowances | hot-signer | revoke_delegation | - | proposed |
| 3 | `act_038791f3` | rotate_signer_credentials | hot-signer | pause_signing, disable_service_account | - | proposed |

## 🔴 OT controller tampering (cold chain): Coordinated OT tampering across 6 sites
`inc_8b7094ab` · 4/4 detector stages matched (exposed_controller, unauthorized_command, fleet_coordination, temp_excursion); level confirmed_impact.

**Blast radius:** controllers: ctl-01, ctl-02, ctl-03, ctl-04, ctl-05, ctl-06; sites: store-01, store-02, store-03, store-04, store-05, store-06; ips: 185.220.101.47

| step | id | action | targets | hard deps | advisory after | status |
|---|---|---|---|---|---|---|
| 1 | `act_fd04a874` | block_ip | 185.220.101.47 | - | - | proposed · ready |
| 2 | `act_bcc80eb8` | restore_safe_setpoints | ctl-01, ctl-02, ctl-03, ctl-04, ctl-05, ctl-06 | block_ip | - | proposed |
| 3 | `act_15990518` | set_controller_local_only | ctl-01, ctl-02, ctl-03, ctl-04, ctl-05, ctl-06 | restore_safe_setpoints | - | proposed |
| 4 | `act_b8e8c339` | dispatch_site_staff | store-01, store-02, store-03, store-04, store-05, store-06 | - | set_controller_local_only | proposed · ready |
| 4 | `act_69d7817a` | quarantine_stock | ctl-01, ctl-02, ctl-03, ctl-04, ctl-05, ctl-06 | - | set_controller_local_only | proposed · ready |
| 5 | `act_23240a15` | reset_controller_credentials | ctl-02, ctl-04, ctl-05, ctl-01, ctl-03, ctl-06 | set_controller_local_only | dispatch_site_staff, quarantine_stock | proposed |

## 🟠 [posture] PHP2Shell patch gap and web-worker RCE: legacy-erp runs PHP 7.4.33 (eol)
`inc_9790c6e0` · 1/3 detector stages matched (patch_gap); level posture. Not yet seen: exploit_attempts, webshell_execution.

**Blast radius:** hosts: legacy-erp

| step | id | action | targets | hard deps | advisory after | status |
|---|---|---|---|---|---|---|
| 1 | `act_d7678662` | segment_host | legacy-erp | - | - | proposed · ready |
| 1 | `act_2f696913` | waf_virtual_patch | legacy-erp | - | - | proposed · ready |
| 2 | `act_a7f79b0e` | upgrade_runtime_branch | legacy-erp | segment_host | - | proposed |

## Invariants

- ✅ posture_scores_below_active_breach
- ✅ posture_verdict_is_needs_info
- ✅ hard_deps_precede_and_step1_unblocked
- ✅ required_containment_order
- ✅ soft_order_never_blocks
- ✅ waf_parallel_to_isolation
- ✅ actors_and_attacker_ips_contained
- ✅ eol_runtime_not_patched_in_place
- ✅ blast_radius_is_full_union
- ✅ one_item_per_incident_action
- ✅ signer_pause_keeps_revocation_lane
- ✅ revocation_covers_all_chains_zero_target
- ✅ revocation_parallel_never_policy_gated
- ✅ allowance_audit_follows_revocation
- ✅ eol_upgrade_gated_on_segmentation
- ✅ active_shell_host_rebuilt_not_patched
- ✅ confirmed_links_have_flow_evidence
