import numpy as np

from snn_ids.features import scale_int, scale_np, scale_torch, shifts_caps


def test_scaling_identical_int_numpy_torch(cfg):
    shifts, caps = shifts_caps(cfg)
    rng = np.random.default_rng(0)
    raw = np.concatenate([rng.integers(0, 40, (500, 9)), rng.integers(0, 1 << 20, (500, 9))])
    a = np.array([scale_int(r, shifts, caps) for r in raw.tolist()])
    b = scale_np(raw, shifts, caps)
    c = scale_torch(raw, shifts, caps).numpy()
    assert (a == b).all() and (a == c).all()
    assert (a >= 0).all() and (a <= np.array(caps)).all()
