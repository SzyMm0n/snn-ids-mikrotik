import numpy as np
import pandas as pd

from snn_ids import baseline
from snn_ids.augment import augment
from snn_ids.labels import IGNORE, Session, label_steps


def test_labels_and_margin():
    ts = np.arange(1, 21) * 2000
    att = pd.DataFrame({"start_ms": [10_000], "end_ms": [16_000], "type": ["scan"]})
    lab = label_steps(ts, att, 2000, 2)
    # steps covering (8,10], (10,12] ... : step index 5 is ts=12000 covering (10,12]
    assert list(lab[5:8]) == ["scan"] * 3
    assert list(lab[3:5]) == [IGNORE] * 2 and list(lab[8:10]) == [IGNORE] * 2
    assert lab[2] == "normal" and lab[10] == "normal"


def _session(cfg, sessions, i=0):
    raw = sessions[i]
    lab = np.full(len(raw), "normal", dtype=object)
    lab[100:130] = "scan"
    raw = raw.copy()
    raw[100:130, 0] += 500
    return Session(f"s{i}", np.arange(len(raw)), raw, lab)


def test_augment_provenance_and_labels(cfg, sessions):
    c = dict(cfg)
    c["augment"] = dict(cfg["augment"], n_samples=20)
    out = augment([_session(cfg, sessions)], c)
    assert len(out) == 20
    for s in out:
        assert (s.raw >= 0).all() and s.raw.dtype == np.int64
        p = s.provenance[0]
        assert ("attack" in p) and ((p["attack"] is None) == (not (s.labels == "scan").any()))


def test_baseline_quiet_on_training_normal(cfg, sessions):
    s = _session(cfg, sessions)
    rules = baseline.fit([s], cfg)
    alerts, _ = baseline.run(rules, s.raw, cfg)
    assert alerts[100:135].any()
    w = rules["window_steps"]
    assert not alerts[: 100].any()


def test_ignore_window_overrides():
    ts = np.arange(1, 21) * 2000
    att = pd.DataFrame({"start_ms": [10_000, 11_000], "end_ms": [16_000, 13_000],
                        "type": ["scan", "ignore"]})
    lab = label_steps(ts, att, 2000, 0)
    assert list(lab[5:8]) == [IGNORE, IGNORE, "scan"]


def test_lab_tool_file_names_and_contract(cfg, tmp_path):
    """snn_logger.py / attack_log.py output (names, columns, types) loads into the pipeline."""
    import sys

    from snn_ids.config import REPO
    from snn_ids.labels import LOG_TYPES, load_labeled_sessions
    sys.path.insert(0, str(REPO))
    import attack_log
    import snn_logger
    assert snn_logger.COLUMNS == ["ts_unix_ms", *cfg["features"]["order"]]
    assert set(attack_log.TYPES) <= set(LOG_TYPES)

    raw, atk = tmp_path / "raw", tmp_path / "attacks"
    raw.mkdir(); atk.mkdir()
    rows = [[1_700_000_000_000 + 2000 * i] + [1] * 9 for i in range(1, 31)]
    pd.DataFrame(rows, columns=snn_logger.COLUMNS).to_csv(raw / "s1_counters.csv", index=False)
    pd.DataFrame([["2023-11-14T22:13:40+00:00", "2023-11-14T22:13:50+00:00", "scan", "x"]],
                 columns=["start_iso", "end_iso", "type", "notes"]).to_csv(atk / "s1_attacks.csv", index=False)
    (s,) = load_labeled_sessions(cfg, raw, atk)
    assert s.name == "s1" and (s.labels == "scan").sum() == 5


def test_wrong_interval_is_rejected(cfg, tmp_path):
    import pytest

    from snn_ids.labels import read_raw_csv
    cols = ["ts_unix_ms", *cfg["features"]["order"]]
    p = tmp_path / "x_counters.csv"
    pd.DataFrame([[1000 * i] + [0] * 9 for i in range(10)], columns=cols).to_csv(p, index=False)
    with pytest.raises(ValueError, match="--interval"):
        read_raw_csv(p, cfg)


def test_augment_noise_keeps_sparse_features_zero(cfg, sessions):
    """Noise only on augment.noise_features: sparse features stay 0 in normal samples."""
    from snn_ids.features import feature_order
    order = feature_order(cfg)
    sparse = [order.index(f) for f in ("psd", "ssh_fail", "winbox_new")]
    s = _session(cfg, sessions)
    s.raw[:, sparse] = 0
    c = dict(cfg)
    c["augment"] = dict(cfg["augment"], n_samples=30, attack_fraction=0.0)
    out = augment([s], c)
    for a in out:
        normal = a.raw[a.labels == "normal"]
        assert len(normal) and (normal[:, sparse] == 0).all()
    noisy = [order.index(f) for f in cfg["augment"]["noise_features"]]
    assert any((a.raw[:, noisy] != 0).any() for a in out)


def test_synthetic_sessions_never_in_test(cfg, tmp_path):
    import pytest

    from snn_ids.config import REPO, data_dirs
    from snn_ids.labels import assert_no_synthetic, is_synthetic
    assert is_synthetic("syn_003_counters.csv", cfg) and not is_synthetic("2026-12-15_s1", cfg)
    with pytest.raises(AssertionError, match="training only"):
        assert_no_synthetic(["a_counters.csv", "syn_001_counters.csv"], cfg, "data/test")
    # the real test folder of this checkout holds no synthetic files
    test_dir = data_dirs(cfg, placeholder=False)["test"]
    assert_no_synthetic([p.name for p in test_dir.glob("*.csv")], cfg, str(test_dir))


def test_logger_reads_config(cfg):
    import sys

    from snn_ids.config import REPO
    sys.path.insert(0, str(REPO))
    import snn_logger
    a = snn_logger.parse_args(["--host", "192.168.88.1", "--session", "x"])
    assert a.api_port == cfg["logger"]["api_port"]
    assert a.syslog_port == cfg["routeros"]["syslog"]["data_port"]
    assert a.interval == cfg["sampling"]["interval_s"]
    assert a.conntrack_property == cfg["routeros"]["conntrack_property"]
    assert a.ssh_fail_regex == cfg["routeros"]["ssh_fail_regex"]
    import re
    assert re.search(a.ssh_fail_regex, "login failure for user test from 192.168.88.40 via ssh")
    import pytest
    with pytest.raises(SystemExit):          # --port is gone: it was mistaken for the syslog port
        snn_logger.parse_args(["--host", "h", "--session", "x", "--port", "5514"])


def test_logger_stops_without_conntrack():
    import sys

    import pytest

    from snn_ids.config import REPO
    sys.path.insert(0, str(REPO))
    import snn_logger

    class Api:
        def path(self, *p):
            if p == ("ip", "firewall", "filter"):
                return [{"comment": c, "packets": 1} for c in snn_logger.COUNTER_RULES]
            return [{}]                       # tracking without total-entries
    r = snn_logger.Router("h", "u", "p", 8728, ["ip", "firewall", "connection", "tracking"],
                          "total-entries")
    r.api = Api()
    with pytest.raises(RuntimeError, match="total-entries"):
        r.read()


def test_recording_without_attack_log_is_never_used_as_normal(cfg, tmp_path, capsys):
    from snn_ids.labels import load_labeled_sessions
    raw, atk = tmp_path / "raw", tmp_path / "attacks"
    raw.mkdir(), atk.mkdir()
    head = ",".join(["ts_unix_ms", *cfg["features"]["order"]])
    rows = "\n".join(f"{t},0,0,0,0,0,0,0,5,0" for t in (2000, 4000, 40000, 42000))
    for day in ("2026-01-01", "2026-01-02"):
        (raw / f"{day}_dom_counters.csv").write_text(f"{head}\n{rows}\n")
    (atk / "2026-01-01_dom_attacks.csv").write_text("start_iso,end_iso,type,notes\n")
    (s,) = load_labeled_sessions(cfg, raw, atk)
    assert s.name == "2026-01-01_dom" and "2026-01-02_dom" in capsys.readouterr().out
    assert list(s.labels) == ["normal", "normal", IGNORE, "normal"]      # gap handled here too
