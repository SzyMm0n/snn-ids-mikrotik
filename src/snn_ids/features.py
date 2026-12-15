"""Counter deltas -> integer input currents. The rules here are shared by training
(numpy/torch), intsim (pure int) and the generated RouterOS script. (Deltas themselves are
computed by snn_logger.py on the logging PC and by snnRead on the router.)

    x_f = min(raw_f >> shift_f, cap_f)          raw_f >= 0 always

Only shifts and clamps, nothing the router can't do.

CLI:  python -m snn_ids.features fit [--placeholder]   # suggest shifts from normal traffic
"""
from __future__ import annotations

import argparse
import math

# numpy / torch are imported inside the functions that need them, so that intsim (and
# router_tools on the logging PC) run with only pyyaml + librouteros installed.


def feature_order(cfg: dict) -> list[str]:
    return list(cfg["features"]["order"])


def shifts_caps(cfg: dict) -> tuple[list[int], list[int]]:
    sc = cfg["features"]["scaling"]
    order = feature_order(cfg)
    return [int(sc[f]["shift"]) for f in order], [int(sc[f]["cap"]) for f in order]


# ---------- deltas -> input currents ----------

def scale_int(raw: list[int], shifts: list[int], caps: list[int]) -> list[int]:
    """Pure-int version (used by intsim). raw values must be >= 0."""
    out = []
    for r, s, c in zip(raw, shifts, caps):
        x = r >> s
        if x > c:
            x = c
        out.append(x)
    return out


def scale_np(raw: np.ndarray, shifts: list[int], caps: list[int]) -> np.ndarray:
    """Vectorised version for training. raw: (..., F) non-negative integers."""
    import numpy as np
    raw = np.asarray(raw, dtype=np.int64)
    if (raw < 0).any():
        raise ValueError("raw deltas must be non-negative")
    return np.minimum(raw >> np.asarray(shifts), np.asarray(caps)).astype(np.int64)


def scale_torch(raw, shifts: list[int], caps: list[int]):
    import torch
    raw = torch.as_tensor(raw, dtype=torch.int64)
    return torch.minimum(raw >> torch.tensor(shifts), torch.tensor(caps))


def suggest_shift(normal_values: np.ndarray, target_max: int = 15, quantile: float = 0.99) -> int:
    """Smallest shift so that the `quantile` of normal traffic lands in 0..target_max."""
    import numpy as np
    q = float(np.quantile(normal_values, quantile)) if len(normal_values) else 0.0
    if q <= target_max:
        return 0
    return math.ceil(math.log2((q + 1) / (target_max + 1)))


def main() -> None:
    import numpy as np
    from .config import data_dirs, load_config
    from .labels import load_labeled_sessions

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("cmd", choices=["fit"])
    ap.add_argument("--placeholder", action="store_true")
    args = ap.parse_args()
    cfg = load_config()
    sessions = load_labeled_sessions(cfg, data_dirs(cfg, args.placeholder)["raw"])
    normal = np.concatenate([s.raw[s.labels == "normal"] for s in sessions])
    print("Suggested scaling (normal 99th percentile -> 0..15):")
    for i, f in enumerate(feature_order(cfg)):
        print(f"  {f:11s} shift: {suggest_shift(normal[:, i])}   "
              f"(current {cfg['features']['scaling'][f]['shift']})")


if __name__ == "__main__":
    main()
