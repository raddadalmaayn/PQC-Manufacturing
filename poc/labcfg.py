"""Lab configuration for the testbed scripts: environment variables, else poc/lab.env (git-ignored).
See lab.env.example for the keys."""
from __future__ import annotations

import os
from pathlib import Path

ENV_FILE = Path(__file__).resolve().parent / "lab.env"


def load() -> dict:
    cfg = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                cfg[k.strip()] = os.path.expanduser(v.strip())
    cfg.update({k: v for k, v in os.environ.items() if k.startswith("PQCM_")})
    return cfg


def require(cfg: dict, *keys: str) -> list:
    missing = [k for k in keys if not cfg.get(k)]
    if missing:
        raise SystemExit(f"missing {', '.join(missing)}: copy poc/lab.env.example to poc/lab.env and fill it in")
    return [cfg[k] for k in keys]
