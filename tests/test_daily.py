import numpy as np
import pandas as pd
import pytest

from snn_ids import daily
from snn_ids.forest import decide, window_features
from snn_ids.intsim import IntSNN
from snn_ids.labels import IGNORE, Session


def _rows(model, per_day):
    return [{"model": model, "day": d, "events": n, "detected": h, "false_alarms": fa,
             "normal_hours": 20.0, **{f"{k}_{x}": 0 for k in ("scan", "bruteforce", "flood")
                                      for x in ("events", "detected")}}
            for d, n, h, fa in per_day]


def _frame(snn, forest=None):
    return pd.DataFrame(_rows("snn", snn) + _rows("forest", forest or snn) + _rows("threshold", snn))


def test_forest_uses_the_routers_decision_rule(cfg):
    """decide() == the decision rule inside intsim, on a net that simply repeats its input."""
    one = {"W": [[1] + [0] * 8], "b": [0], "k": 1, "theta": 1}
    model = {"scaling": {"shifts": [0] * 9, "caps": [63] * 9}, "decision": cfg["decision"],
             "hidden": one, "output": {**one, "W": [[1]]}}
    spikes = (np.random.default_rng(1).random(600) < 0.4).astype(int)
    res = IntSNN(model).run([[int(s)] + [0] * 8 for s in spikes])
    assert [r.out_spikes[0] for r in res] == spikes.tolist()
    want = [r.alerts[0] for r in res]
    assert sum(want) > 5 and decide(spikes, cfg).tolist() == want


def test_window_features_see_only_the_past(cfg):
    raw = np.random.default_rng(2).integers(0, 50, (80, 9))
    changed = raw.copy()
    changed[50:] = 0
    a, b = window_features(raw, cfg), window_features(changed, cfg)
    assert (a[:50] == b[:50]).all() and not (a[50:] == b[50:]).all()


def test_row_after_a_gap_is_ignored(cfg):
    ts = np.array([2, 4, 6, 40, 42]) * 1000
    s = Session("s", ts, np.zeros((5, 9), int), np.full(5, "flood", dtype=object))
    assert daily.ignore_after_gaps(s, cfg) == 1
    assert list(s.labels) == ["flood"] * 3 + [IGNORE, "flood"]


def test_unlabelled_and_unfinished_days_are_skipped(cfg, tmp_path):
    raw, atk = tmp_path / "raw", tmp_path / "attacks"
    raw.mkdir(), atk.mkdir()
    cols = ["ts_unix_ms", *cfg["features"]["order"]]
    for name, day in (("a", 22), ("b", 23), ("c", 24)):
        t0 = int(pd.Timestamp(f"2026-12-{day} 10:00", tz="Europe/Warsaw").timestamp() * 1000)
        pd.DataFrame([[t0 + 2000 * i] + [0] * 9 for i in range(5)], columns=cols).to_csv(
            raw / f"{name}_counters.csv", index=False)
        if name != "b":
            (atk / f"{name}_attacks.csv").write_text("start_iso,end_iso,type,notes\n")
    days, notes = daily.load_days(cfg, raw, atk, "2026-12-24")
    assert list(days) == ["2026-12-22"] and len(notes) == 2


def test_trend_compares_only_common_days(cfg):
    before = _frame([("d1", 4, 2, 1), ("d2", 4, 3, 1)])
    # the new day is terrible, but on d1 and d2 the model improved
    now = _frame([("d1", 4, 4, 1), ("d2", 4, 3, 0), ("d3", 4, 0, 50)])
    assert daily.trend(now, before, cfg).startswith("LEPIEJ na 2 wspólnych dniach (8 ataków): wykryte +2")
    assert daily.trend(before, now, cfg).startswith("GORZEJ")


@pytest.mark.parametrize("snn,forest,want", [
    ([("d", 8, 8, 0)], None, "ZA MAŁO DANYCH"),
    ([("d", 30, 29, 1)], None, "KRYTERIA SPEŁNIONE"),
    ([("d", 30, 20, 0)], None, "KRYTERIA NIESPEŁNIONE"),
    ([("d", 30, 29, 9)], None, "KRYTERIA NIESPEŁNIONE"),
    ([("d", 30, 27, 0)], [("d", 30, 30, 0)], "KRYTERIA NIESPEŁNIONE"),
])
def test_verdict(cfg, snn, forest, want):
    assert daily.verdict(daily.summarise(_frame(snn, forest)), cfg)[0] == want


def test_wilson_is_wide_for_few_attacks():
    lo, hi = daily.wilson(8, 8)
    assert lo < 0.7 and hi == pytest.approx(1.0)


def test_test_days_are_never_trained_on(cfg, tmp_path, monkeypatch):
    from snn_ids import train
    from snn_ids.labels import is_test_day
    c = {**cfg, "data": {**cfg["data"], "test_from": "2026-12-29"}}
    assert is_test_day("2026-12-29", c) and not is_test_day("2026-12-28", c)
    assert not is_test_day("2026-12-29", {**cfg, "data": {**cfg["data"], "test_from": None}})
    ts = [int(pd.Timestamp(f"2026-12-{d} 10:00", tz="Europe/Warsaw").timestamp() * 1000) for d in (28, 29)]
    ss = [Session(f"s{t}", np.array([t]), np.zeros((1, 9), int), np.array(["normal"], object)) for t in ts]
    monkeypatch.setattr(train, "load_labeled_sessions", lambda *a: ss)
    assert [s.name for s in train.load_training_sessions(c, False, False, False)] == [f"s{ts[0]}"]

    seen = {}

    def fake_train(sessions, cfg_):
        seen["train"] = sessions
        return {m: (lambda raw: np.zeros(len(raw), int)) for m in daily.MODELS}
    monkeypatch.setattr(daily, "load_days",
                        lambda cfg_, raw, *a: ({"2026-12-28": ss[:1], "2026-12-29": ss[1:]}, [])
                        if raw.name == "raw" else ({}, []))
    monkeypatch.setattr(daily, "train_all", fake_train)
    daily.run_final(c, False, tmp_path)
    assert seen["train"] == ss[:1]
