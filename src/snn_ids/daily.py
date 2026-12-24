"""Nightly run: train and compare SNN / random forest / threshold rule on all days so far.

    python -m snn_ids.daily                # cross-validation on data/raw (cron: tools/daily.sh)
    python -m snn_ids.daily --final        # ONCE, at the end: test days and the verdict

Nightly mode never tests on data/test or on days from `data.test_from` on. Every day of data/raw is tested by
models that did not see it (cross-validation by calendar day), so all attack windows count.

Is it better than yesterday? A new day also brings new attacks, so the totals of two runs
are not comparable. The trend therefore compares only the days that BOTH runs tested: same
attacks, but today's models had more training data.

Writes reports/daily/history.csv (one row per run and model), per_day.csv (one row per run,
model and tested day) and latest.md.
"""
from __future__ import annotations

import argparse
import math
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import numpy as np
import pandas as pd

from . import baseline
from .augment import augment
from .config import data_dirs, load_config, repo_path
from .forest import Forest
from .intsim import IntSNN
from .labels import (ATTACK_TYPES, IGNORE, Session, assert_no_synthetic, attack_log_path,
                     day_of, is_synthetic, is_test_day, load_session, session_name)
from .metrics import Metrics
from .train import fit, split_sessions

MODELS = ("snn", "forest", "threshold")


# ---------- loading ----------

def ignore_after_gaps(s: Session, cfg: dict) -> int:
    """The first row after a hole in the recording may hold the packets of the whole hole
    (or a fresh counter baseline). Mark it `ignore`; returns the number of holes."""
    limit = cfg["daily"]["gap_steps"] * cfg["sampling"]["interval_s"] * 1000
    after = np.flatnonzero(np.diff(s.ts_ms) > limit) + 1
    s.labels[after] = IGNORE
    return len(after)


def load_days(cfg: dict, raw_dir: Path, attacks_dir: Path, today: str | None) -> tuple[dict, list[str]]:
    """{day: [sessions]} and notes. Skips what would poison the result: a day still being
    recorded, and a recording without an attack log (its attacks would count as normal)."""
    days: dict[str, list[Session]] = {}
    notes = []
    for path in sorted(raw_dir.glob("*.csv")):
        name = session_name(path)
        if is_synthetic(name, cfg):
            continue
        if not attack_log_path(attacks_dir, name).exists():
            notes.append(f"POMINIĘTO {name}: brak protokołu ataków. Jeśli ataków nie było, "
                         "utwórz plik z samym nagłówkiem.")
            continue
        s = load_session(cfg, path, attacks_dir)
        if len(s) == 0:
            notes.append(f"POMINIĘTO {name}: pusty plik.")
            continue
        day = day_of(s, cfg)
        if day == today:
            notes.append(f"POMINIĘTO {name}: dzień jeszcze trwa.")
            continue
        gaps = ignore_after_gaps(s, cfg)
        if gaps:
            notes.append(f"{name}: dziury w nagraniu: {gaps} (pierwszy wiersz po każdej = ignore).")
        days.setdefault(day, []).append(s)
    return days, notes


# ---------- training and testing ----------

def train_all(sessions: list[Session], cfg: dict) -> dict:
    """The three models on identical data. {model name: function raw -> alerts}"""
    tr, val = split_sessions(sessions, cfg["data"]["val_fraction"], cfg["train"]["seed"])
    aug = augment(tr, cfg)
    snn, _ = fit(tr, val, aug, cfg, verbose=False)
    forest = Forest(tr, val, aug, cfg)
    rules = baseline.fit(tr, cfg)
    return {"snn": lambda raw: np.array([max(r.alerts) for r in IntSNN(snn).run(raw.tolist())]),
            "forest": forest.alerts,
            "threshold": lambda raw: baseline.run(rules, raw, cfg)[0]}


def test_day(models: dict, day: str, sessions: list[Session], cfg: dict) -> list[dict]:
    rows = []
    for name, alerts_of in models.items():
        met = Metrics()
        for s in sessions:
            met.add(s.labels, alerts_of(s.raw), ["attack"], cfg["evaluate"]["detect_grace_steps"],
                    cfg["sampling"]["interval_s"], s.name)
        row = {"model": name, "day": day, "events": len(met.events),
               "detected": sum(e["detected"] for e in met.events),
               "false_alarms": met.false_alarms, "normal_hours": round(met.normal_hours, 4)}
        for k in ATTACK_TYPES:
            ev = [e for e in met.events if e["type"] == k]
            row[f"{k}_events"], row[f"{k}_detected"] = len(ev), sum(e["detected"] for e in ev)
        rows.append(row)
    return rows


def cross_validate(days: dict, cfg: dict) -> pd.DataFrame:
    names = sorted(days)
    k = min(len(names), cfg["daily"]["max_folds"])
    rows = []
    for i in range(k):
        held = names[i::k]
        print(f"fold {i + 1}/{k}: test {', '.join(held)}", flush=True)
        models = train_all([s for d in names if d not in held for s in days[d]], cfg)
        for d in held:
            rows += test_day(models, d, days[d], cfg)
    return pd.DataFrame(rows)


# ---------- summary, trend, verdict ----------

def wilson(hit: int, n: int) -> tuple[float, float]:
    """95 % interval of a rate: with few attacks it is wide, and that is the point."""
    if n == 0:
        return float("nan"), float("nan")
    z, p = 1.96, hit / n
    mid, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (mid - half) / (1 + z * z / n)), min(1.0, (mid + half) / (1 + z * z / n))


def summarise(per_day: pd.DataFrame) -> pd.DataFrame:
    out = []
    for name in MODELS:
        t = per_day[per_day["model"] == name].drop(columns=["model", "day"]).sum(numeric_only=True)
        n, hit, fa = int(t["events"]), int(t["detected"]), int(t["false_alarms"])
        lo, hi = wilson(hit, n)
        row = {"model": name, "events": n, "detected": hit,
               "detection_rate": hit / n if n else float("nan"), "ci_low": lo, "ci_high": hi,
               "false_alarms": fa,
               "fa_per_hour": fa / t["normal_hours"] if t["normal_hours"] else float("nan"),
               "f1": 2 * hit / (n + hit + fa) if n + hit + fa else float("nan")}
        for k in ATTACK_TYPES:
            row[k] = f"{int(t[f'{k}_detected'])}/{int(t[f'{k}_events'])}"
        out.append(row)
    return pd.DataFrame(out).set_index("model")


def trend(now: pd.DataFrame, before: pd.DataFrame | None, cfg: dict) -> str:
    """SNN now vs. the previous run, on the days both of them tested."""
    if before is None or before.empty:
        return "pierwszy przebieg, nie ma z czym porównać"
    a, b = (d[d["model"] == "snn"].set_index("day") for d in (now, before))
    # a day whose recording or attack log changed in between is not the same test any more
    common = [d for d in a.index.intersection(b.index)
              if a.at[d, "events"] == b.at[d, "events"]
              and abs(a.at[d, "normal_hours"] - b.at[d, "normal_hours"]) < 0.01]
    if not common:
        return "brak wspólnych dni z poprzednim przebiegiem"
    a, b = a.loc[common].sum(numeric_only=True), b.loc[common].sum(numeric_only=True)
    d_hit, d_fa = int(a["detected"] - b["detected"]), int(a["false_alarms"] - b["false_alarms"])

    def score(t) -> float:
        return (t["detected"] / t["events"] if t["events"] else 0.0) \
            - cfg["train"]["select_fa_penalty"] * t["false_alarms"] / max(t["normal_hours"], 1e-9)
    diff = score(a) - score(b)
    word = "bez zmian" if abs(diff) < 1e-9 else "LEPIEJ" if diff > 0 else "GORZEJ"
    small = " Różnica jednego ataku to za mało, żeby wyciągać wnioski." if abs(d_hit) == 1 else ""
    return (f"{word} na {len(common)} wspólnych dniach ({int(a['events'])} ataków): "
            f"wykryte {d_hit:+d}, fałszywe alarmy {d_fa:+d}.{small}")


def verdict(summary: pd.DataFrame, cfg: dict) -> tuple[str, list[str]]:
    c, snn, rf = cfg["success"], summary.loc["snn"], summary.loc["forest"]
    if snn["events"] < c["min_events"]:
        return "ZA MAŁO DANYCH", [f"{int(snn['events'])} ataków, potrzeba co najmniej {c['min_events']}"]
    checks = [
        (snn["detection_rate"] >= c["min_detection_rate"],
         f"wykrywalność {snn['detection_rate']:.0%} (cel: co najmniej {c['min_detection_rate']:.0%})"),
        (snn["fa_per_hour"] <= c["max_fa_per_hour"],
         f"fałszywe alarmy {snn['fa_per_hour']:.2f}/h (cel: najwyżej {c['max_fa_per_hour']}/h)"),
        (rf["detection_rate"] - snn["detection_rate"] <= c["max_gap_to_forest"] + 1e-9,
         f"SNN {snn['detection_rate']:.0%} kontra las losowy {rf['detection_rate']:.0%} "
         f"(strata najwyżej {c['max_gap_to_forest']:.0%})")]
    return ("KRYTERIA SPEŁNIONE" if all(ok for ok, _ in checks) else "KRYTERIA NIESPEŁNIONE",
            [f"{'OK ' if ok else 'NIE'} {text}" for ok, text in checks])


def report(title: str, summary: pd.DataFrame, cfg: dict, notes: list[str], trend_text: str | None,
           placeholder: bool) -> str:
    head, checks = verdict(summary, cfg)
    names = {"snn": "SNN", "forest": "las losowy", "threshold": "prosty próg"}
    L = ["> **DANE UDAWANE (placeholder): to nie są wyniki.**", ""] if placeholder else []
    L += [f"# {title}", "", f"**{head}**", ""] + [f"- {c}" for c in checks]
    if trend_text:
        L += ["", f"SNN względem poprzedniego przebiegu: {trend_text}"]
    L += ["", "| model | wykryte ataki | 95% przedział | fałszywe alarmy/h | F1 | "
          + " | ".join(ATTACK_TYPES) + " |", "|---" * (5 + len(ATTACK_TYPES)) + "|"]
    for m, r in summary.iterrows():
        L.append(f"| {names[m]} | {r['detected']}/{r['events']} | {r['ci_low']:.0%}–{r['ci_high']:.0%} | "
                 f"{r['fa_per_hour']:.2f} | {r['f1']:.2f} | " + " | ".join(r[k] for k in ATTACK_TYPES) + " |")
    if notes:
        L += ["", "## Uwagi o danych", ""] + [f"- {n}" for n in notes]
    return "\n".join(L) + "\n"


def _append(path: Path, df: pd.DataFrame) -> None:
    df.to_csv(path, mode="a", header=not path.exists(), index=False)


# ---------- modes ----------

def run_daily(cfg: dict, placeholder: bool, include_today: bool, out: Path) -> str:
    tz = ZoneInfo(cfg["labels"]["attack_log_timezone"])
    now = datetime.now(tz)
    dirs = data_dirs(cfg, placeholder)
    days, notes = load_days(cfg, dirs["raw"], dirs["attacks"],
                            None if include_today else now.date().isoformat())
    for n in notes:
        print(n)
    need = cfg["daily"]["min_days"]
    held = sorted(d for d in days if is_test_day(d, cfg))
    if held:
        print(f"dni testowe, nieużywane w przebiegu nocnym: {', '.join(held)}")
        days = {d: s for d, s in days.items() if d not in held}
    if len(days) < need:
        raise SystemExit(f"pełnych dni: {len(days)}, potrzeba co najmniej {need}. Zbieraj dalej.")
    per_day = cross_validate(days, cfg)
    summary = summarise(per_day)

    out.mkdir(parents=True, exist_ok=True)
    detail = out / "per_day.csv"
    before = None
    if detail.exists():
        old = pd.read_csv(detail)
        before = old[old["run_at"] == old["run_at"].iloc[-1]]
    text = report(f"Przebieg {now:%Y-%m-%d %H:%M}, dni: {len(days)} ({min(days)} – {max(days)})",
                  summary, cfg, notes, trend(per_day, before, cfg), placeholder)
    run = {"run_at": now.isoformat(timespec="seconds"), "days": len(days), "last_day": max(days)}
    h = summary.reset_index().round(4)
    for i, (k, v) in enumerate(run.items()):
        h.insert(i, k, v)
    per_day.insert(0, "run_at", run["run_at"])
    _append(out / "history.csv", h)
    _append(detail, per_day)
    (out / "latest.md").write_text(text, encoding="utf-8")
    return text


def run_final(cfg: dict, placeholder: bool, out: Path) -> str:
    dirs = data_dirs(cfg, placeholder)
    test_files = sorted(dirs["test"].glob("*.csv"))
    assert_no_synthetic([p.name for p in test_files], cfg, str(dirs["test"]))
    days, notes = load_days(cfg, dirs["raw"], dirs["attacks"], None)
    test, test_notes = load_days(cfg, dirs["test"], dirs["attacks"], None)
    overlap = set(days) & set(test)
    if overlap:
        raise SystemExit(f"te same dni są w raw i w test: {sorted(overlap)}")
    test |= {d: s for d, s in days.items() if is_test_day(d, cfg)}
    days = {d: s for d, s in days.items() if d not in test}
    if not test or not days:
        raise SystemExit(f"brak dni {'treningowych' if test else 'testowych (data/test albo data.test_from)'}")
    models = train_all([s for d in sorted(days) for s in days[d]], cfg)
    summary = summarise(pd.DataFrame([r for d in sorted(test) for r in test_day(models, d, test[d], cfg)]))
    text = report(f"Wynik końcowy na danych testowych ({len(test)} dni testowych, {len(days)} treningowych)",
                  summary, cfg, notes + test_notes, None, placeholder)
    out.mkdir(parents=True, exist_ok=True)
    # one file per run: repeated looks at the test set stay visible
    (out / f"final_{datetime.now():%Y%m%d_%H%M%S}.md").write_text(text, encoding="utf-8")
    return text


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--final", action="store_true", help="evaluate once on the test days")
    ap.add_argument("--include-today", action="store_true", help="also use the unfinished day")
    ap.add_argument("--placeholder", action="store_true")
    ap.add_argument("--config")
    args = ap.parse_args()
    cfg = load_config(args.config)
    out = repo_path("reports", "daily_placeholder" if args.placeholder else "daily")
    print(run_final(cfg, args.placeholder, out) if args.final
          else run_daily(cfg, args.placeholder, args.include_today, out))


if __name__ == "__main__":
    main()
