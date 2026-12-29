"""Centralized, environment-driven configuration for NervStack."""

from __future__ import annotations

import os
import stat
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal, Self

from pydantic import Field, PrivateAttr, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from nervstack.paths import PathError, directory, regular_file


def application_dir() -> Path:
    """Resolve the platform default without creating or discovering any reports."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData/Local")
    elif sys.platform == "darwin":
        base = Path.home() / "Library/Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    if not base.is_absolute() or ".." in base.parts:
        raise PathError("Choose an absolute application data location outside the repository.")
    if os.name == "posix" and directory(base).exists():
        info = base.stat()
        if info.st_uid != os.geteuid() or (
            info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX
        ):
            raise PathError("Use an operator-owned application data parent without shared writes.")
    return base / "nervstack"


class Settings(BaseSettings):
    """Validated application settings loaded from environment variables or .env."""

    # Populated only by the managed storage selector, never by settings or a request.
    _storage_owner: str | None = PrivateAttr(default=None)

    model_config = SettingsConfigDict(
        env_prefix="NERVSTACK_",
        hide_input_in_errors=True,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    def __init__(self, **values: Any) -> None:
        if "_env_file" not in values:
            values["_env_file"] = regular_file(Path(".env"))
        super().__init__(**values)

    @field_validator("data_dir", mode="before")
    @classmethod
    def explicit_data_dir(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            raise ValueError("Choose a private data directory or unset NERVSTACK_DATA_DIR.")
        return value

    @property
    def managed(self) -> bool:
        return (
            "data_dir" not in self.model_fields_set
            and self.duckdb_path == self.data_dir / "nervstack.duckdb"
            and self.parquet_dir == self.data_dir / "lake"
        )

    def at_directory(self, root: Path) -> Self:
        return self.model_copy(
            update={
                "data_dir": root,
                "duckdb_path": root / "nervstack.duckdb",
                "parquet_dir": root / "lake",
            }
        )

    @model_validator(mode="after")
    def storage_defaults(self) -> Self:
        if "duckdb_path" not in self.model_fields_set:
            self.duckdb_path = self.data_dir / "nervstack.duckdb"
        if "parquet_dir" not in self.model_fields_set:
            self.parquet_dir = self.data_dir / "lake"
        return self

    # --- Execution & AWS Concurrency ---
    demo_mode: bool = False
    aws_regions: list[str] = Field(default_factory=lambda: ["us-east-1", "us-west-2"])
    max_concurrency: int = Field(default=16, ge=1, le=64)
    max_worker_threads: int = Field(default=16, ge=1, le=64)
    metric_cache_ttl_minutes: int = Field(default=30, ge=0, le=1440)
    lookback_days: int = Field(default=30, ge=7, le=90)

    # --- Storage & Lakehouse Paths ---
    data_dir: Path = Field(default_factory=application_dir)
    duckdb_path: Path = Path("nervstack.duckdb")
    parquet_dir: Path = Path("lake")
    s3_lake_bucket: str | None = None

    # --- FinOps & ML Thresholds ---
    cpu_idle_threshold: float = Field(default=5.0, ge=0.1, le=50.0)
    min_confidence_score: float = Field(default=0.75, ge=0.0, le=1.0)
    weekly_lag_hours: int = Field(default=168, ge=24)

    # --- Adaptive AI / IaC Remediation ---
    llm_provider: Literal["auto", "bedrock", "ollama", "rule_based"] = "auto"
    bedrock_model_id: str | None = None
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5-coder"
    github_token: SecretStr | None = None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance so .env is parsed only once per process."""
    return Settings()
