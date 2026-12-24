"""Train the SNN with QAT and export the integer model.

    python -m snn_ids.train [--placeholder] [--include-synthetic]

1. load labelled sessions from data/raw (or the placeholder root); with --include-synthetic
   also the SYNTHETIC sessions from data/synthetic (tools/make_synthetic.py, default off;
   syn_* files are skipped otherwise, also if someone copied them into data/raw),
2. split train / validation BY SESSION, then augment the training sessions only,
3. BPTT on random windows (burn_in + window steps; loss only on the last `window`),
4. after every epoch, stream the validation sessions through intsim (the real, integer
   model) with the m-of-n decision rule and keep the best epoch,
5. write models/<name>.pt (float params) and models/<name>.int.json (the deployed model),
   and fit + save the baseline on the same training sessions.
"""
from __future__ import annotations

import argparse
import json
import math

import numpy as np
import torch

from . import baseline
from .augment import augment
from .config import data_dirs, git_hash, load_config, repo_path
from .features import feature_order, scale_np, shifts_caps
from .intsim import IntSNN
from .labels import (ATTACK_TYPES, IGNORE, Session, assert_no_synthetic, day_of, is_synthetic,
                     is_test_day, load_labeled_sessions)
from .metrics import Metrics
from .model import SNN


def targets(labels: np.ndarray, outputs: list[str]) -> tuple[np.ndarray, np.ndarray]:
    """Per-step targets (N, O) in {0,1} and a loss mask (N,) excluding `ignore` steps."""
    tgt = np.zeros((len(labels), len(outputs)), dtype=np.float64)
    for j, o in enumerate(outputs):
        tgt[:, j] = np.isin(labels, ATTACK_TYPES) if o == "attack" else labels == o
    return tgt, (labels != IGNORE).astype(np.float64)


def split_sessions(sessions: list[Session], frac: float, seed: int):
    rng = np.random.default_rng(seed)
    idx = rng.permutation(len(sessions))
    n_val = max(1, math.ceil(frac * len(sessions))) if len(sessions) > 1 else 0
    val = [sessions[i] for i in sorted(idx[:n_val])]
    tr = [sessions[i] for i in sorted(idx[n_val:])]
    return tr, val


def make_int_model(net: SNN, cfg: dict, training_data: list[str]) -> dict:
    shifts, caps = shifts_caps(cfg)
    m = net.to_int_dict()
    m.update({
        "name": cfg["model"]["name"],
        "features": feature_order(cfg),
        "outputs": list(cfg["model"]["outputs"]),
        "scaling": {"shifts": shifts, "caps": caps},
        "decision": dict(cfg["decision"]),
        "git_hash": git_hash(),
        "training_data": training_data,
    })
    return m


def evaluate_int(model: dict, sessions: list[Session], cfg: dict) -> Metrics:
    met = Metrics()
    for s in sessions:
        sim = IntSNN(model)
        alerts = np.array([r.alerts for r in sim.run(s.raw.tolist())])
        met.add(s.labels, alerts, model["outputs"], cfg["evaluate"]["detect_grace_steps"],
                cfg["sampling"]["interval_s"], s.name)
    return met


def load_training_sessions(cfg: dict, placeholder: bool, include_synthetic: bool,
                           verbose: bool = True) -> list[Session]:
    sessions = load_labeled_sessions(cfg, data_dirs(cfg, placeholder)["raw"])
    syn_in_raw = [s for s in sessions if is_synthetic(s.name, cfg)]
    sessions = [s for s in sessions if not is_synthetic(s.name, cfg)]
    if syn_in_raw and verbose:
        print(f"skipping {len(syn_in_raw)} synthetic session(s) found in data/raw "
              f"(use --include-synthetic, which reads {cfg['data']['synthetic_root']})")
    held = [s.name for s in sessions if len(s) and is_test_day(day_of(s, cfg), cfg)]
    if held:
        sessions = [s for s in sessions if s.name not in held]
        if verbose:
            print(f"not training on {held}: test days (data.test_from)")
    if include_synthetic:
        root = repo_path(cfg["data"]["synthetic_root"])
        syn = load_labeled_sessions(cfg, root / "raw", root / "attacks")
        if verbose:
            print(f"including {len(syn)} SYNTHETIC session(s) from {root} "
                  "(validation on them is optimistic)")
        sessions += syn
    test_dir = data_dirs(cfg, placeholder)["test"]
    assert_no_synthetic([p.name for p in test_dir.glob("*.csv")], cfg, str(test_dir))
    return sessions


def fit(tr: list[Session], val: list[Session], aug: list[Session], cfg: dict,
        verbose: bool = True) -> tuple[dict, dict]:
    """Train on `tr` + `aug`, pick the epoch on `val`. Returns (integer model, float state).
    Writes nothing to disk (also used by daily.py for cross-validation)."""
    t = cfg["train"]
    torch.manual_seed(t["seed"])
    rng = np.random.default_rng(t["seed"])
    shifts, caps = shifts_caps(cfg)
    outputs = cfg["model"]["outputs"]
    pool = tr + aug
    if verbose:
        print(f"train sessions {[s.name for s in tr]}\nval sessions   {[s.name for s in val]}\n"
              f"augmented samples {len(aug)}")

    seqs = []
    for s in pool:
        x = scale_np(s.raw, shifts, caps).astype(np.float64)
        y, m = targets(s.labels, outputs)
        seqs.append((x, y, m))
    n_pos = sum(float((y.max(1) * m).sum()) for _, y, m in seqs)
    n_all = sum(float(m.sum()) for _, _, m in seqs)
    pos_w = t["pos_weight"]
    if pos_w == "auto":
        pos_w = max(1.0, (n_all - n_pos) / max(n_pos, 1.0))
    if verbose:
        print(f"attack steps {n_pos:.0f}/{n_all:.0f}  pos_weight {pos_w:.2f}")

    net = SNN(len(shifts), cfg["model"], t["surrogate_slope"])
    opt = torch.optim.Adam(net.parameters(), lr=t["lr"])
    L = t["burn_in"] + t["window"]
    long_seqs = [s for s in seqs if len(s[0]) >= L]

    best = (-math.inf, None, -1)
    for epoch in range(t["epochs"]):
        net.train()
        for _ in range(t["batches_per_epoch"]):
            xb, yb, mb = [], [], []
            for k in rng.integers(0, len(long_seqs), t["batch"]):
                x, y, m = long_seqs[k]
                o = int(rng.integers(0, len(x) - L + 1))
                xb.append(x[o:o + L]); yb.append(y[o:o + L]); mb.append(m[o:o + L])
            x = torch.tensor(np.stack(xb, 1))                    # (L, B, F)
            y = torch.tensor(np.stack(yb, 1))[t["burn_in"]:]     # (W, B, O)
            m = torch.tensor(np.stack(mb, 1))[t["burn_in"]:, :, None]
            _, so, _ = net(x)
            so = so[t["burn_in"]:]
            # spike-count loss per window: attack steps should fire at target_rate,
            # normal steps should not fire at all
            c_pos = (so * y * m).sum(0)
            n_p = (y * m).sum(0)
            c_neg = (so * (1 - y) * m).sum(0)
            loss = (pos_w * (c_pos - t["target_rate"] * n_p) ** 2 + c_neg ** 2).mean() / t["window"]
            opt.zero_grad()
            loss.backward()
            opt.step()

        model = make_int_model(net, cfg, [s.name for s in tr])
        met = evaluate_int(model, val, cfg)
        score = met.score(t["select_fa_penalty"])
        if verbose:
            print(f"epoch {epoch:3d} loss {loss.item():8.3f}  val det {met.detection_rate():.2f} "
                  f"FA/h {met.fa_per_hour:.2f}  score {score:.3f}")
        if score >= best[0]:          # ties: prefer the later (longer-trained) epoch
            best = (score, model, epoch)
            best_state = {k: v.clone() for k, v in net.state_dict().items()}

    score, model, epoch = best
    model["selected_epoch"] = epoch
    model["validation_data"] = [s.name for s in val]
    if verbose:
        print(f"best epoch {epoch} (score {score:.3f})")
    return model, best_state


def train(cfg: dict, placeholder: bool, verbose: bool = True,
          include_synthetic: bool = False) -> dict:
    sessions = load_training_sessions(cfg, placeholder, include_synthetic, verbose)
    if not sessions:
        raise SystemExit("no training sessions found")
    tr, val = split_sessions(sessions, cfg["data"]["val_fraction"], cfg["train"]["seed"])
    model, best_state = fit(tr, val, augment(tr, cfg), cfg, verbose)
    model["placeholder_data"] = placeholder
    model["synthetic_data"] = include_synthetic
    name = cfg["model"]["name"]
    out = repo_path("models")
    out.mkdir(exist_ok=True)
    (out / f"{name}.int.json").write_text(json.dumps(model, indent=1))
    torch.save(best_state, out / f"{name}.pt")
    baseline.save(baseline.fit(tr, cfg), out / f"{name}.baseline.json")
    if verbose:
        print(f"-> models/{name}.int.json")
    return model


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--placeholder", action="store_true", help="train on placeholder data")
    ap.add_argument("--include-synthetic", action="store_true",
                    help="also train on data/synthetic (tools/make_synthetic.py); default off")
    ap.add_argument("--config")
    args = ap.parse_args()
    train(load_config(args.config), args.placeholder, include_synthetic=args.include_synthetic)


if __name__ == "__main__":
    main()
