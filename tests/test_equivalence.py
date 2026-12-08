"""The quantised torch model and intsim must produce identical spike trains."""
import numpy as np
import torch

from snn_ids.features import scale_np, shifts_caps
from snn_ids.intsim import IntSNN


def test_torch_matches_intsim(cfg, sessions, net_and_model):
    net, model = net_and_model
    shifts, caps = shifts_caps(cfg)
    total_spikes = out_spikes = 0
    for raw in sessions:
        x = torch.tensor(scale_np(raw, shifts, caps))[:, None, :]       # (T, 1, F)
        with torch.no_grad():
            hs, os_, _ = net(x)
        res = IntSNN(model).run(raw.tolist())
        assert np.array_equal(hs[:, 0].numpy().astype(int), np.array([r.hidden_spikes for r in res]))
        assert np.array_equal(os_[:, 0].numpy().astype(int), np.array([r.out_spikes for r in res]))
        total_spikes += int(hs.sum())
        out_spikes += int(os_.sum())
    assert total_spikes > 0 and out_spikes > 0, "test is vacuous without spikes"


def test_torch_streaming_state_carries(cfg, sessions, net_and_model):
    """Running in two chunks with carried state == running in one go (streaming)."""
    net, _ = net_and_model
    shifts, caps = shifts_caps(cfg)
    x = torch.tensor(scale_np(sessions[0], shifts, caps))[:, None, :]
    with torch.no_grad():
        _, full, _ = net(x)
        _, a, st = net(x[:100])
        _, b, _ = net(x[100:], st)
    assert torch.equal(full, torch.cat([a, b]))


def test_trained_model_matches_intsim_on_test_set(cfg):
    """Acceptance check on the real artefacts: the saved float model, quantised, and the
    exported int.json give identical spikes on every test session (real data if present,
    else placeholder). Skipped until a model has been trained."""
    import json

    import pytest

    from snn_ids.config import data_dirs, repo_path
    from snn_ids.labels import load_labeled_sessions
    from snn_ids.model import SNN

    name = cfg["model"]["name"]
    pt, js = repo_path("models", f"{name}.pt"), repo_path("models", f"{name}.int.json")
    if not (pt.exists() and js.exists()):
        pytest.skip("no trained model yet (run make demo)")
    model = json.loads(js.read_text())
    dirs = data_dirs(cfg, placeholder=model.get("placeholder_data", False))
    sessions = load_labeled_sessions(cfg, dirs["test"], dirs["attacks"])
    if not sessions:
        pytest.skip("no test sessions")
    net = SNN(len(model["features"]), cfg["model"], cfg["train"]["surrogate_slope"])
    net.load_state_dict(torch.load(pt))
    assert net.to_int_dict()["hidden"] == model["hidden"]
    shifts, caps = model["scaling"]["shifts"], model["scaling"]["caps"]
    for s in sessions:
        x = torch.tensor(scale_np(s.raw, shifts, caps))[:, None, :]
        with torch.no_grad():
            hs, os_, _ = net(x)
        res = IntSNN(model).run(s.raw.tolist())
        assert np.array_equal(os_[:, 0].numpy().astype(int), np.array([r.out_spikes for r in res]))
        assert np.array_equal(hs[:, 0].numpy().astype(int), np.array([r.hidden_spikes for r in res]))
