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
