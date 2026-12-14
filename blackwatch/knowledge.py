"""Threat-intel knowledge base distilled from the Black October 2026 incidents.

Facts here are taken from public reporting (Oct-Nov 2026). Keep this file the
single source of truth for versions, vendors and playbook guidance so detectors
and the LLM agent never invent them. Update it as advisories change.
"""
from __future__ import annotations

# ---------------------------------------------------------------------------
# PHP2Shell (CVE-2026-109618, CVE-2026-109619)
# PHP shipped 8.5.12 / 8.4.27 / 8.3.36 / 8.2.35 on 2026-10-21. CVSS v4.0 9.2.
# PHP: "There are no complete mitigations, updating is the only safe choice."
# CISA added both to KEV (federal patch deadline 2026-10-29).
# CVE-2026-115560 (2026-10-23) is a separate, narrower RCE condition involving
# session upload progress that the 2026-10-21 releases do NOT fix.
# ---------------------------------------------------------------------------
PHP_FIXED: dict[str, tuple[int, int, int]] = {
    "8.5": (8, 5, 12),
    "8.4": (8, 4, 27),
    "8.3": (8, 3, 36),
    "8.2": (8, 2, 35),
}
PHP_CVES = ["CVE-2026-109618", "CVE-2026-109619"]
PHP_FOLLOWUP_CVE = "CVE-2026-115560"

# Processes a PHP worker should never spawn in normal operation.
WEB_WORKER_PARENTS = {"php-fpm", "php-cgi", "php", "apache2", "httpd", "lsphp"}
SUSPICIOUS_CHILDREN = {"sh", "bash", "dash", "zsh", "curl", "wget", "nc", "ncat",
                       "python", "python3", "perl", "base64", "socat", "busybox"}

# ---------------------------------------------------------------------------
# Cold-chain / OT controller tampering (France, night of 2026-10-11/12)
# Remote control systems of refrigeration at hundreds of supermarkets were
# compromised; forced defrost drove units up to ~50 C. INCIBE-CERT cites
# Danfoss, Copeland and Dixell controllers. ANSSI said campaigns were likely
# still active days later.
# ---------------------------------------------------------------------------
OT_WATCHED_VENDORS = {"danfoss", "copeland", "dixell"}
OT_DANGEROUS_COMMANDS = {"force_defrost", "setpoint_change", "stop_compressor",
                         "disable_alarm", "firmware_update", "config_write"}
# Max safe product temperature (C) by unit class.
OT_TEMP_LIMITS = {"freezer": -12.0, "chiller": 8.0, "cold_room": 5.0}
OT_FLEET_SITES_THRESHOLD = 3       # distinct sites hit ...
OT_FLEET_WINDOW_MIN = 30           # ... within this many minutes => coordinated

# ---------------------------------------------------------------------------
# Identity -> SaaS warehouse -> comms channel hijack (ASOS, 2026-10-06)
# Attacker impersonated a trusted contact to get an employee account, used the
# credentials on third-party platforms (Snowflake) and pushed an extortion
# notification through the company's own app.
# ---------------------------------------------------------------------------
IDP_RISKY_TYPES = {"mfa_reset", "password_reset", "mfa_device_added", "helpdesk_reset"}
EXFIL_ROWS_THRESHOLD = 500_000
EXFIL_STAGE_PREFIXES_TRUSTED = ("s3://corp-", "gcs://corp-", "azure://corp-")
EXTORTION_KEYWORDS = {"hacked", "leak", "telegram", "ransom", "we have your data",
                      "compromised", "engage with us", "pay"}

# ---------------------------------------------------------------------------
# Signing-service abuse (Binance, 2026-10-29)
# ~$6.3B moved off hot wallets across 10 chains, most in ~20 minutes. Binance
# says intruders abused an internal signing service and Ethereum EIP-7702;
# found no evidence of private-key leak. Attributed to DPRK (TraderTraitor).
# About $2.85B was frozen/intercepted afterwards via issuers and partners.
# ---------------------------------------------------------------------------
SIGNER_BURST_WINDOW_MIN = 10
SIGNER_BURST_USD = 1_000_000
SIGNER_MULTICHAIN_THRESHOLD = 3
SIGNER_SINGLE_TX_REVIEW_USD = 250_000

PLAYBOOKS: dict[str, dict] = {
    "identity_saas_exfil": {
        "name": "Identity takeover -> SaaS exfil -> comms hijack",
        "black_october_ref": "ASOS, 6 Oct 2026",
        "kill_chain": ["helpdesk social engineering / MFA reset", "anomalous login",
                       "bulk warehouse export", "broadcast via company comms channel"],
        "mitre": ["T1656 Impersonation", "T1078 Valid Accounts",
                  "T1530 Data from Cloud Storage", "T1567 Exfiltration Over Web Service"],
        "actions": ["revoke_sessions", "disable_account", "lock_comms_channel",
                    "rotate_saas_credentials", "block_external_stage", "notify_dpo"],
    },
    "ot_cold_chain": {
        "name": "OT controller tampering (cold chain)",
        "black_october_ref": "French supermarkets, 11-12 Oct 2026",
        "kill_chain": ["internet-exposed controller", "remote command from non-BMS source",
                       "fleet-wide setpoint/defrost changes", "product temperature excursion"],
        "mitre": ["T0883 Internet Accessible Device (ICS)", "T0855 Unauthorized Command Message (ICS)",
                  "T0831 Manipulation of Control (ICS)"],
        "actions": ["block_ip", "set_controller_local_only", "dispatch_site_staff",
                    "quarantine_stock", "reset_controller_credentials"],
    },
    "php2shell": {
        "name": "PHP2Shell patch gap and web-worker RCE",
        "black_october_ref": "PHP CVE-2026-109618/109619, disclosed 21 Oct 2026",
        "kill_chain": ["unpatched internet-facing PHP", "worker crash/OOM noise",
                       "web worker spawns shell", "post-exploitation"],
        "mitre": ["T1190 Exploit Public-Facing Application", "T1059.004 Unix Shell",
                  "T1105 Ingress Tool Transfer"],
        "actions": ["patch_php", "isolate_host", "waf_virtual_patch", "rotate_app_secrets",
                    "open_ticket"],
    },
    "signer_abuse": {
        "name": "Signing-service abuse / hot-wallet drain",
        "black_october_ref": "Binance, 29 Oct 2026",
        "kill_chain": ["signer policy change or new delegation (EIP-7702)",
                       "transfers to non-allowlisted destinations", "multi-chain burst"],
        "mitre": ["T1078 Valid Accounts", "T1565 Data Manipulation",
                  "T1657 Financial Theft"],
        "actions": ["pause_signing", "revoke_delegation", "notify_issuers_for_freeze",
                    "rotate_signer_credentials"],
    },
}


def playbook_brief(name: str) -> dict:
    return PLAYBOOKS.get(name, {})


# ---------------------------------------------------------------------------
# Deterministic scoring inputs
# ---------------------------------------------------------------------------
# Stages each detector can actually observe (denominator for stage coverage).
DETECTOR_STAGES: dict[str, list[str]] = {
    "identity_saas_exfil": ["account_takeover_setup", "anomalous_login", "bulk_exfil", "comms_hijack"],
    "ot_cold_chain": ["exposed_controller", "unauthorized_command", "fleet_coordination", "temp_excursion"],
    "php2shell": ["patch_gap", "exploit_attempts", "webshell_execution"],
    "signer_abuse": ["policy_tamper", "delegation", "unlisted_destination", "drain_burst"],
}
POSTURE_STAGES = {"patch_gap", "exposed_controller"}
# Stages where harm has already landed.
IMPACT_STAGES = {"comms_hijack", "drain_burst", "temp_excursion", "webshell_execution"}
# match level -> corroboration band. Bands do not overlap, so a posture alert can
# never score the same as (or above) an active breach.
LEVEL_BANDS: dict[str, tuple[float, float]] = {
    "posture": (0.0, 0.30),
    "single_signal": (0.35, 0.55),
    "multi_stage": (0.60, 0.80),
    "confirmed_impact": (0.85, 1.00),
}
LEVEL_VERDICT = {"posture": "needs_info", "single_signal": "likely_true_positive",
                 "multi_stage": "likely_true_positive", "confirmed_impact": "true_positive"}

KNOWN_CHAINS = {"eth", "bsc", "arb", "base", "polygon", "op", "avax", "sol", "btc", "tron"}

# Safe setpoints (C) restored after cold-chain tampering; override per unit class in policy.json.
DEFAULT_SAFE_SETPOINTS = {"freezer": -18.0}

# ---------------------------------------------------------------------------
# Containment ordering invariants (checked by invariants.py and the test suite)
# (A, B): when both actions exist in one incident, A must be a HARD prerequisite of B
# (directly or transitively).
# ---------------------------------------------------------------------------
REQUIRED_ORDER: dict[str, list[tuple[str, str]]] = {
    "signer_abuse": [("pause_signing", "rotate_signer_credentials"), ("pause_signing", "revoke_delegation"),
                     ("pause_signing", "disable_service_account"), ("pause_signing", "restore_signer_policy"),
                     ("revoke_delegation", "audit_revoke_token_allowances")],
    "php2shell": [("isolate_host", "rotate_app_secrets"), ("isolate_host", "patch_php"),
                  ("block_ip", "rotate_app_secrets"), ("block_ip", "patch_php"),
                  ("segment_host", "upgrade_runtime_branch")],
    "ot_cold_chain": [("block_ip", "restore_safe_setpoints"),
                      ("restore_safe_setpoints", "set_controller_local_only"),
                      ("set_controller_local_only", "reset_controller_credentials")],
}
# (A, B): A is listed in B.recommended_after (advisory) and is NOT a hard dependency.
SOFT_ORDER: dict[str, list[tuple[str, str]]] = {
    "ot_cold_chain": [("set_controller_local_only", "dispatch_site_staff"),
                      ("set_controller_local_only", "quarantine_stock")],
}
# Actions that must never be hard-blocked: people, food safety and fund freezes can't wait on IT.
NEVER_HARD_BLOCKED = {"dispatch_site_staff", "quarantine_stock", "notify_issuers_for_freeze", "notify_dpo"}


# ---------------------------------------------------------------------------
# v0.2.1 EIP-7702 containment
# Per EIP-7702, an authorization to the zero address clears the account's code,
# and an authorization signed with chain_id 0 is valid on every chain that
# implements EIP-7702, so revocation is issued per chain the wallet operates on.
# ---------------------------------------------------------------------------
ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
REVOCATION_LANE = "eip7702_zero_addr_revocation"
REVOCATION_POST_CHECK = "eth_getCode == 0x"
REVOCATION_GAS_PAYER = "external_relayer"
ALLOWANCE_SCOPES = ["erc20_approve", "erc20_permit", "erc721_setApprovalForAll", "erc1155_setApprovalForAll"]
