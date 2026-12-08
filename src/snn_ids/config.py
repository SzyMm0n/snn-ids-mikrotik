"""Load config.yaml (the single source of truth) and resolve repo paths."""
from __future__ import annotations

import subprocess
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = REPO / "config.yaml"


def load_config(path: str | Path | None = None) -> dict:
    with open(path or DEFAULT_CONFIG) as f:
        return yaml.safe_load(f)


def repo_path(*parts: str) -> Path:
    return REPO.joinpath(*parts)


def data_dirs(cfg: dict, placeholder: bool) -> dict[str, Path]:
    """raw/, attacks/, test/ under the real or the placeholder data root."""
    root = repo_path(cfg["data"]["placeholder_root" if placeholder else "root"])
    return {"root": root, "raw": root / "raw", "attacks": root / "attacks", "test": root / "test"}


def git_hash() -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], cwd=REPO, capture_output=True,
            text=True, check=True,
        ).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return "unknown (not a git checkout)"
