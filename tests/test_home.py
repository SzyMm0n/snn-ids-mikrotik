"""home/: the kit stays consistent with the rest of the repo (nothing here talks to a network)."""
import importlib.util
import random
import re
import subprocess

import numpy as np
import pandas as pd
import pytest

from snn_ids.config import REPO
from snn_ids.labels import load_session

HOME = REPO / "home"


@pytest.fixture
def traffic(monkeypatch):
    monkeypatch.setenv("SNN_REPO", str(REPO))
    spec = importlib.util.spec_from_file_location("home_traffic", HOME / "services" / "home_traffic.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("path", ["containers/install.sh", "containers/provision.sh",
                                  "monitoring/snn-health", "monitoring/snn-watch"])
def test_shell_syntax(path):
    subprocess.run(["bash", "-n", str(HOME / path)], check=True)


def test_installer_uses_files_that_exist():
    text = (HOME / "containers" / "install.sh").read_text()
    files = re.findall(r'pct push "\$id" (?!/)(\S+)', text) + re.findall(r"install -m 755 (\S+)", text)
    assert len(files) == 4
    for f in files:
        assert (HOME / "containers" / f).is_file(), f


def test_router_answers_every_name_the_generator_asks_for(traffic):
    names = re.findall(r"dns static add name=(\S+)", (HOME / "router" / "home.rsc").read_text())
    assert sorted(names) == sorted(traffic.lab.DNS_NAMES)


def test_traffic_plan_is_ordered_and_covers_every_action(traffic):
    t0, seen, last = 1_800_000_000.0, set(), 0.0
    for t, kind in traffic.plan("dom", random.Random(0), t0):
        assert t >= last
        last = t
        seen.add(kind)
        if t > t0 + 3 * 86400:
            break
    assert seen == set(traffic.PROFILES["dom"])


def test_home_recording_and_attack_log_match_the_pipeline(cfg, tmp_path):
    """File names, columns and quoting exactly as the home logger and the Kali log write them."""
    t0 = int(pd.Timestamp("2026-01-01T10:00:00+01:00").timestamp() * 1000)
    rows = [[t0 + 2000 * i] + [0] * 9 for i in range(1, 121)]
    raw = tmp_path / "2026-01-01_dom_counters.csv"
    pd.DataFrame(rows, columns=["ts_unix_ms", *cfg["features"]["order"]]).to_csv(raw, index=False)
    (tmp_path / "2026-01-01_dom_attacks.csv").write_text(
        "start_iso,end_iso,type,notes\n"
        '2026-01-01T10:01:00+01:00,2026-01-01T10:01:30+01:00,flood,"wariant=x; cel=y; rc=0; trwalo=30s"\n'
        '2026-01-01T10:01:40+01:00,2026-01-01T10:02:10+01:00,scan,"wariant=x; cel=y; rc=0; trwalo=30s"\n')
    s = load_session(cfg, raw, tmp_path)
    assert s.name == "2026-01-01_dom"
    assert np.sum(s.labels == "flood") == 15 and np.sum(s.labels == "scan") == 15
