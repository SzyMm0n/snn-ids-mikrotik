"""Home infrastructure: the kit stays consistent with the rest of the repo (nothing here talks to a network)."""
import importlib.util
import os
import random
import re
import subprocess

import numpy as np
import pandas as pd
import pytest

from snn_ids.config import REPO
from snn_ids.labels import load_session

HOME = REPO


@pytest.fixture
def traffic(monkeypatch):
    monkeypatch.setenv("SNN_REPO", str(REPO))
    spec = importlib.util.spec_from_file_location("home_traffic", HOME / "services" / "home_traffic.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("path", ["containers/install.sh", "containers/provision.sh",
                                  "monitoring/snn-health", "monitoring/snn-watch",
                                  "services/snn-attacks-pull"])
def test_shell_syntax(path):
    subprocess.run(["bash", "-n", str(HOME / path)], check=True)


def test_installer_uses_files_that_exist():
    text = (HOME / "containers" / "install.sh").read_text()
    files = re.findall(r'pct push "\$id" (?!/)(\S+)', text) + re.findall(r"install -m 755 (\S+)", text)
    assert len(files) == 4
    for f in files:
        assert (HOME / "containers" / f).is_file(), f


def test_router_answers_every_name_the_generator_asks_for(traffic):
    names = re.findall(r"dns static add name=(\S+)", (HOME / "routeros" / "home.rsc").read_text())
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


# ---------- snn-attacks-pull, with stand-ins for rsync, pct and curl ----------

HEAD = "start_iso,end_iso,type,notes\n"
ROW = '2026-01-0{d}T10:00:00+01:00,2026-01-0{d}T10:00:30+01:00,{t},"x; y"\n'
STUBS = {
    "rsync": '[ -z "$RSYNC_FAIL" ] || exit 12\ncp "$FAKE_KALI"/* "${@: -1}"',
    "pct": 'cmd=$1; shift 2\ncase $cmd in push) cp "$1" "$2" ;; exec) shift; "$@" ;; esac',
    "curl": 'printf "%s\\n" "$@" >> "$CURL_LOG"',
}


@pytest.fixture
def pull(tmp_path):
    for d in ("bin", "kali", "ct"):
        (tmp_path / d).mkdir()
    for name, body in STUBS.items():
        p = tmp_path / "bin" / name
        p.write_text(f"#!/usr/bin/env bash\n{body}\n")
        p.chmod(0o755)
    (tmp_path / "watch.conf").write_text("CT_LOGGER=881\nNTFY_URL=http://ntfy.invalid/x\n")
    (tmp_path / "attacks.conf").write_text(f"KALI=u@kali.invalid\nDST={tmp_path / 'ct'}\n")

    def run(now, **env):
        log = tmp_path / "curl.log"
        log.unlink(missing_ok=True)
        r = subprocess.run([str(HOME / "services" / "snn-attacks-pull")], capture_output=True, text=True, env={
            **os.environ, "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "SNN_NOW": now,
            "SNN_WATCH_CONF": str(tmp_path / "watch.conf"), "FAKE_KALI": str(tmp_path / "kali"),
            "SNN_ATTACKS_CONF": str(tmp_path / "attacks.conf"), "CURL_LOG": str(log), "RSYNC_FAIL": "", **env})
        return r.returncode, log.read_text() if log.exists() else ""
    run.kali, run.ct = tmp_path / "kali", tmp_path / "ct"
    return run


def _name(d):
    return f"2026-01-0{d}_dom_attacks.csv"


def test_pull_copies_finished_days_only(pull):
    for d in (1, 2):
        (pull.kali / _name(d)).write_text(HEAD + ROW.format(d=d, t="scan"))
    (pull.kali / "notes_attacks.csv").write_text("x")
    assert pull("2026-01-02 12:00") == (0, "")              # day 2 still running
    assert [p.name for p in pull.ct.iterdir()] == [_name(1)]
    assert pull("2026-01-02 23:40") == (0, "")
    assert sorted(p.name for p in pull.ct.iterdir()) == [_name(1), _name(2)]
    assert pull("2026-01-03 00:15") == (0, "")              # second run: nothing to do


def test_pull_extends_but_never_drops_rows(pull):
    one, two = HEAD + ROW.format(d=1, t="scan"), HEAD + ROW.format(d=1, t="scan") + ROW.format(d=1, t="flood")
    kali, ct = pull.kali / _name(1), pull.ct / _name(1)
    kali.write_text(two), ct.write_text(one)
    assert pull("2026-01-01 23:40")[0] == 0 and ct.read_text() == two
    edited = two + ROW.format(d=1, t="ignore")              # added by hand in the container
    ct.write_text(edited)
    assert pull("2026-01-01 23:40")[0] == 0 and ct.read_text() == edited
    kali.write_text(HEAD + ROW.format(d=1, t="flood"))
    rc, alert = pull("2026-01-01 23:40")
    assert rc == 1 and _name(1) in alert and ct.read_text() == edited


def test_pull_reports_missing_broken_and_unreachable(pull):
    rc, alert = pull("2026-01-01 23:40")
    assert rc == 1 and "brak protokołu za 2026-01-01" in alert
    (pull.kali / _name(1)).write_text(HEAD + ROW.format(d=1, t="ddos"))
    rc, alert = pull("2026-01-01 23:40")
    assert rc == 1 and "zły nagłówek albo typ" in alert and not list(pull.ct.iterdir())
    (pull.ct / _name(1)).write_text(HEAD)
    rc, alert = pull("2026-01-01 23:40", RSYNC_FAIL="1")
    assert rc == 1 and "nie udało się pobrać" in alert
