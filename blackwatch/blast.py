"""Typed blast radius (fixes #3 and #5).

The old version truncated a sorted entity list to 8 items, which silently
dropped svc-ci-deployer and store-02..06. This is a full set union over every
finding's entities and facts, grouped by type, with no truncation.
"""
from __future__ import annotations

import re

from . import knowledge as kb
from .models import Asset, Incident

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
HOST_KINDS = {"web_server", "saas", "comms_channel", "signing_service", "endpoint"}
TYPES = ["identities", "hosts", "controllers", "sites", "ips", "addresses", "chains"]
_PLACEHOLDERS = {"warehouse", "comms", "organization", "?", "None", ""}


def classify(entity: str, assets: dict[str, Asset], sites: set[str]) -> str | None:
    if entity in _PLACEHOLDERS:
        return None
    a = assets.get(entity)
    if a is not None:
        return "controllers" if a.kind == "ot_controller" else "hosts"
    if entity in sites or entity.startswith("store-"):
        return "sites"
    if IP_RE.match(entity):
        return "ips"
    if ADDR_RE.match(entity):
        return "addresses"
    if entity in kb.KNOWN_CHAINS:
        return "chains"
    return "identities"


def _fact_values(facts: dict) -> list[str]:
    out: list[str] = []
    for k, v in facts.items():
        if k in {"untrusted_excerpt", "keywords", "geo", "command", "value", "vendor", "version",
                 "php_status", "unit_class", "policy_id", "requested_via", "parent", "child",
                 "external_stage"}:
            continue
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, list):
            out.extend(x for x in v if isinstance(x, str))
    return out


def radius(inc: Incident, assets: dict[str, Asset]) -> dict[str, list[str]]:
    sites = {a.site for a in assets.values() if a.site}
    buckets: dict[str, set[str]] = {t: set() for t in TYPES}
    for f in inc.findings:
        for e in list(f.entities) + _fact_values(f.facts):
            t = classify(str(e), assets, sites)
            if t:
                buckets[t].add(str(e))
    # a controller implies its site
    for c in list(buckets["controllers"]):
        if assets[c].site:
            buckets["sites"].add(assets[c].site)
    return {t: sorted(v) for t, v in buckets.items() if v}
