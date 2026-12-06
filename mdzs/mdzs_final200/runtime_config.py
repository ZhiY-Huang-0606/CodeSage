"""Shared final-runtime configuration; the existing .env is only read."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file_encoding="utf-8", extra="ignore")
    deepseek_api_key: str = Field(default="", repr=False)
    deepseek_base_url: str = "https://api.deepseek.com/v1"
    api_token: str = Field(default="", repr=False)
    host: str = "127.0.0.1"
    port: int = Field(default=8001, ge=1, le=65535)
    max_input_chars: int = Field(default=160000, ge=1000)
    max_active_jobs: int = Field(default=2, ge=1, le=16)


def load_settings(project):
    project = Path(project).resolve()
    # Same priority as before: process environment, then the project's .env.
    return Settings(_env_file=project / ".env")


def source_fingerprint(project):
    """Hash experimental execution code and protocol, excluding UI/data/jobs."""
    root = Path(project).resolve() / "mdzs_final200"
    paths = list(root.glob("*.py"))
    paths += [root / name for name in (
        "vulnerability_checklist.txt", "selection_200.json", "reference_400.json",
        "development_history.json")]
    h = hashlib.sha256()
    for path in sorted(paths):
        if path.is_file():
            h.update(path.relative_to(root).as_posix().encode("utf-8"))
            h.update(path.read_bytes())
    return h.hexdigest()
