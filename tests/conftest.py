from __future__ import annotations

from pathlib import Path

import pytest

from blackwatch import bundle, demo
from blackwatch.pipeline import BlackWatch, load_assets, load_events, load_policy


@pytest.fixture()
def demo_data(tmp_path: Path):
    out = demo.write(tmp_path / "demo")
    assets = load_assets(out / "assets.json")
    return load_events(out / "events.jsonl"), assets, load_policy(out / "policy.json", assets)


def run(tmp_path: Path, events, assets, ctx, name: str = "state"):
    bw = BlackWatch(tmp_path / name)
    bw.scan(events, assets, ctx, log=lambda *_: None)  # default llm="none" -> rule_only
    return bw, bundle.build(bw)


@pytest.fixture()
def scanned(tmp_path, demo_data):
    return run(tmp_path, *demo_data)
