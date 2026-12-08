# SNN-IDS: technical overview of the pipeline

> The step-by-step lab procedure (architecture, who does what) is in `README.md`.

A spiking-neural-network intrusion detector that runs **on the router itself**, written in
RouterOS script (integer maths only). Training happens on a laptop. Read `CLAUDE.md` for the
full brief. This repo is purely defensive: it contains no attack code.

```
router counters ─► snn_logger.py ─► data/raw/*_counters.csv ───┐
attack_log.py ────────────────────► data/attacks/*_attacks.csv ┼─► labels ─► augment ─► train (QAT)
                                                               │                          │
                                    data/test/*_counters.csv ──┴─► evaluate               │
                                                                                          ▼
                      router ◄─ routeros/*.rsc ◄─ export_routeros.py ◄─ models/<name>.int.json
```

## Setup

```sh
make venv            # Python 3.12 venv in .venv (uv), installs the package + pytest + matplotlib
make demo            # whole pipeline on PLACEHOLDER data, then pytest
```

`make demo` generates fake sessions under `data/placeholder/` and trains `models/snn_ids_o1.*`.
It also writes `routeros/*.rsc` and `reports/snn_ids_o1.md`. **Every number it produces is
fake.** The report says so in its first line.

## Collecting real data

Done in the lab with the two standalone scripts in the repo root (they only need
`librouteros`, so the logging PC does not need torch). See `README.md` for the procedure.

- `snn_logger.py` writes `data/raw/<session>_counters.csv` (or `--out-dir data/test`). It
  reads the counters over the API and counts SSH failures from the router's syslog (UDP 5514).
  `--interval` must equal `sampling.interval_s` (2 s).
- `attack_log.py` writes `data/attacks/<session>_attacks.csv`. Types are `scan`,
  `bruteforce`, `flood` and `ignore`; an `ignore` window is excluded from training and metrics.
- `labels.py` pairs `<s>_counters.csv` with `<s>_attacks.csv`. It rejects a CSV with the
  wrong row spacing or empty values.
- Record **every attack variant in at least one training session**. On placeholder data the
  SNN missed UDP floods because the only UDP-flood session landed in validation.
  `augment.py` only rescales and re-times recorded attacks; it cannot invent a new kind.
- Afterwards, `make real` runs train → export → evaluate on `data/test/`. To check the
  scaling against normal traffic, run `python -m snn_ids.features fit`.

## On the router (always on CHR 7.10 first)

Before touching a real router: `/export file=before-snn` and `/system backup save name=before-snn`.

1. **Verify assumptions.** Upload `routeros/checks.rsc` and run `/import file-name=checks.rsc`.
   Record the answers in `config.yaml` where it says `VERIFY ON CHR`: the conntrack property,
   the SSH failure log text, `:timestamp` and the script policy. Then re-run the export.
2. **Install.** Upload `counters.rsc`, `snn_step.rsc` and `install.rsc`, then run
   `/import file-name=install.rsc`. This adds the counter rules, the `snn-step` scheduler
   (every 2 s), the `snn-boot` scheduler, the logging and the whitelist.
3. **Replay check (bit-exact).** Upload `snn_replay.rsc` (made by `make export`, or
   `export_routeros.py ... --replay data/test/<s>.csv`), then:
   ```
   /import file-name=snn_replay.rsc
   :global snnReplay; $snnReplay
   ```
   and on the laptop:
   ```sh
   .venv/bin/python -m snn_ids.router_tools replay-check models/snn_ids_o1.int.json <same csv> --host <router>
   ```
   It prints `OK ... bit for bit`, or the first steps that differ.
4. **Benchmark.** Run `:global snnBench; $snnBench`, then
   `python -m snn_ids.router_tools bench --host <router>` (password from `$SNN_PASSWORD`). This prints ms/step for the model
   and for the counter reads (target: under 300 ms in total on the RB2011). The same commands
   work in a lab session on the real RB2011.
5. **Alerts.** On the logging PC, run `python -m snn_ids.alert_listener`. The router sends its
   `snn-alert` lines by syslog to `routeros.syslog.remote:alert_port` (5515).
6. **Uninstall.** Run `/import file-name=uninstall.rsc`, then compare `/export` with
   `before-snn.rsc`. They must be identical.

Blocking (phase 3) is off by default. To enable it, set `routeros.blocking.enabled: true` and
re-export. On an alert, suspect sources from the `snn-src-*` lists are added to `snn-blocked`
with a timeout. `snn-whitelist` is always checked first.

## Files

| | |
|---|---|
| `config.yaml` | every tunable number |
| `snn_logger.py`, `attack_log.py` | lab tools: data logger and attack-window log (repo root) |
| `src/snn_ids/features.py` | `x = min(raw >> shift, cap)` |
| `src/snn_ids/intsim.py` | **reference** integer model (pure Python ints) |
| `src/snn_ids/model.py` | QAT model: integer-exact forward pass, snnTorch fast-sigmoid surrogate |
| `src/snn_ids/train.py` | split by session → augment → BPTT → selects the epoch on intsim |
| `src/snn_ids/export_routeros.py` | generates every `.rsc` except `checks.rsc` |
| `src/snn_ids/router_tools.py` | replay check and benchmark parsing |
| `src/snn_ids/baseline.py`, `evaluate.py`, `metrics.py` | comparison and report |
| `tests/rsc_translate.py` | runs the generated `snnCore` script as Python in the tests |

## Status of the acceptance criteria (CLAUDE.md §8)

- [x] `make demo` runs end to end on placeholder data.
- [x] `pytest`: feature scaling is identical in int, numpy and torch, and in the generated
      script, which the tests translate and execute. The quantised torch model and `intsim`
      give identical spikes, including the trained model on the test set. The generated
      `snnCore` matches `intsim` on membranes, spikes and alerts.
- [ ] Replay on CHR matches `intsim`: needs the CHR (`router_tools replay-check`).
- [ ] Step runtime on CHR: `$snnBench` and `router_tools bench` exist but have not been run yet.
- [ ] Report on real held-out data: needs lab data.
- [ ] `uninstall.rsc` diff on CHR: not verified yet.

The RouterOS scripts are generated from documented 7.x syntax but **have not yet run on a
router**. Expect to fix small syntax details on the CHR. The items most likely to need
changes are the `VERIFY ON CHR` entries, the `place-before` placement and the replay data lines.
