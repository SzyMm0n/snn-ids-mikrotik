"""Evaluate the integer SNN (via intsim) and the baseline on held-out test sessions.

    python -m snn_ids.evaluate models/snn_ids_o1.int.json [--placeholder]

Test sessions come from data/test/ and, from day `data.test_from` on, from data/raw/ (real,
never augmented, never trained on). Writes
reports/<model>.md with: detection rate per attack type, false alarms per hour of normal
traffic, median time to detect, a confusion matrix (event level; meaningful for O = 3),
and a timeline plot per session if matplotlib is installed.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np

from . import baseline
from .config import data_dirs, load_config, repo_path
from .intsim import IntSNN
from .labels import (ATTACK_TYPES, assert_no_synthetic, day_of, is_synthetic, is_test_day,
                     load_labeled_sessions)
from .metrics import Metrics


def _fmt(v: float, nd: int = 2) -> str:
    return "–" if v is None or (isinstance(v, float) and np.isnan(v)) else f"{v:.{nd}f}"


def _plot(path: Path, s, snn_out, snn_alerts, base_alerts, order) -> bool:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return False
    t = np.arange(len(s)) * 1.0
    fig, ax = plt.subplots(3, 1, figsize=(12, 6), sharex=True,
                           gridspec_kw={"height_ratios": [3, 1, 1]})
    for i, f in enumerate(order):
        ax[0].plot(t, np.log1p(s.raw[:, i]), lw=0.7, label=f)
    ax[0].set_ylabel("log(1+raw)")
    ax[0].legend(ncol=5, fontsize=7, loc="upper right")
    att = np.isin(s.labels, ATTACK_TYPES)
    for a in ax:
        a.fill_between(t, 0, 1, where=att, transform=a.get_xaxis_transform(), color="tab:red", alpha=0.12, lw=0)
    ax[1].vlines(t[snn_out.any(1)], 0, 1, lw=0.6, color="tab:blue")
    ax[1].set_ylabel("SNN\nspikes")
    ax[2].vlines(t[snn_alerts.any(1)], 0, 1, color="tab:blue", lw=1.5, label="SNN alert")
    ax[2].vlines(t[base_alerts > 0], 0, 0.6, color="tab:orange", lw=1.5, label="baseline alert")
    ax[2].legend(fontsize=7, loc="upper right")
    ax[2].set_xlabel("step")
    for a in ax[1:]:
        a.set_yticks([])
    fig.suptitle(s.name + "   (shaded = labelled attack)")
    fig.tight_layout()
    fig.savefig(path, dpi=110)
    plt.close(fig)
    return True


def evaluate(model_path: Path, cfg: dict, placeholder: bool) -> Path:
    model = json.loads(model_path.read_text())
    name = model["name"]
    rules = json.loads((model_path.parent / f"{name}.baseline.json").read_text())
    dirs = data_dirs(cfg, placeholder)
    assert_no_synthetic([p.name for p in dirs["test"].glob("*.csv")], cfg, str(dirs["test"]))
    sessions = load_labeled_sessions(cfg, dirs["test"], dirs["attacks"])
    if cfg["data"].get("test_from") and not placeholder:
        sessions += [s for s in load_labeled_sessions(cfg, dirs["raw"], dirs["attacks"])
                     if len(s) and not is_synthetic(s.name, cfg) and is_test_day(day_of(s, cfg), cfg)]
    if not sessions:
        raise SystemExit(f"no test sessions in {dirs['test']} and no test days (data.test_from)")
    leak = set(model["training_data"]) & {s.name for s in sessions}
    if leak:
        raise SystemExit(f"test sessions were used for training: {leak}")
    grace, iv = cfg["evaluate"]["detect_grace_steps"], cfg["sampling"]["interval_s"]
    snn_m, base_m = Metrics(), Metrics()
    rep_dir = repo_path("reports")
    rep_dir.mkdir(exist_ok=True)
    plots = []
    for s in sessions:
        res = IntSNN(model).run(s.raw.tolist())
        out = np.array([r.out_spikes for r in res])
        al = np.array([r.alerts for r in res])
        snn_m.add(s.labels, al, model["outputs"], grace, iv, s.name)
        b_al, _ = baseline.run(rules, s.raw, cfg)
        base_m.add(s.labels, b_al[:, None], ["attack"], grace, iv, s.name)
        png = rep_dir / f"{name}_{s.name}.png"
        if _plot(png, s, out, al, b_al, model["features"]):
            plots.append(png.name)

    L = []
    if placeholder or model.get("placeholder_data"):
        L += ["> **PLACEHOLDER DATA — these numbers are NOT results.** The model and/or the",
              "> test set are synthetic (src/snn_ids/placeholder_data.py). Re-run on real",
              "> sessions before reporting anything.", ""]
    L += [f"# Evaluation: {name}", "",
          f"- model: `{model_path.name}`, git `{model['git_hash']}`, selected epoch "
          f"{model.get('selected_epoch')}",
          f"- outputs: {', '.join(model['outputs'])}; decision {model['decision']['m']} of "
          f"{model['decision']['n']}, cooldown {model['decision']['cooldown_steps']} steps",
          f"- trained on: {', '.join(model['training_data'])}",
          f"- test sessions: {', '.join(s.name for s in sessions)} "
          f"({snn_m.normal_hours:.2f} h of normal traffic, {len(snn_m.events)} attack events)",
          f"- an event counts as detected if an alert fires inside it or up to {grace} steps after",
          "", "## Summary", "",
          "| | SNN (intsim) | Baseline |", "|---|---|---|"]
    L.append(f"| detection rate (all) | {_fmt(snn_m.detection_rate())} | {_fmt(base_m.detection_rate())} |")
    for k in ATTACK_TYPES:
        n = sum(e["type"] == k for e in snn_m.events)
        L.append(f"| detection rate {k} (n={n}) | {_fmt(snn_m.detection_rate(k))} | "
                 f"{_fmt(base_m.detection_rate(k))} |")
    L.append(f"| false alarms / hour normal | {_fmt(snn_m.fa_per_hour)} | {_fmt(base_m.fa_per_hour)} |")
    L.append(f"| median time to detect [s] | {_fmt(snn_m.median_ttd(), 1)} | {_fmt(base_m.median_ttd(), 1)} |")
    for k in ATTACK_TYPES:
        L.append(f"| median time to detect {k} [s] | {_fmt(snn_m.median_ttd(k), 1)} | "
                 f"{_fmt(base_m.median_ttd(k), 1)} |")

    L += ["", "## Baseline rules (fitted on the training split)", "",
          f"Alert if the sum over the last {rules['window_steps']} steps exceeds:", ""]
    L += [f"- `{f}` > {v}" for f, v in rules["rules"].items()]

    L += ["", "## Confusion matrix (events; rows = true type, columns = first alerting output)", ""]
    cm = snn_m.confusion(model["outputs"])
    cols = [*model["outputs"], "missed"]
    L += ["| true \\ predicted | " + " | ".join(cols) + " |", "|---" * (len(cols) + 1) + "|"]
    L += [f"| {k} | " + " | ".join(str(cm[k][c]) for c in cols) + " |" for k in ATTACK_TYPES]
    if len(model["outputs"]) == 1:
        L += ["", "_O = 1: the single output only says `attack`; the matrix shows detected vs missed._"]

    L += ["", "## Events", "", "| session | type | start step | length | SNN ttd [s] | baseline ttd [s] |",
          "|---|---|---|---|---|---|"]
    for e, b in zip(snn_m.events, base_m.events):
        L.append(f"| {e['session']} | {e['type']} | {e['start']} | {e['steps']} | "
                 f"{_fmt(e['ttd_s'], 0) if e['detected'] else 'missed'} | "
                 f"{_fmt(b['ttd_s'], 0) if b['detected'] else 'missed'} |")
    if plots:
        L += ["", "## Timelines", ""] + [f"![{p}]({p})" for p in plots]
    else:
        L += ["", "_Plots skipped: matplotlib is not installed._"]
    out = rep_dir / f"{name}.md"
    out.write_text("\n".join(L) + "\n")
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("model", type=Path)
    ap.add_argument("--placeholder", action="store_true")
    args = ap.parse_args()
    print(f"report: {evaluate(args.model, load_config(), args.placeholder)}")


if __name__ == "__main__":
    main()
