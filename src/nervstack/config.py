"""Centralized, environment-driven configuration for NervStack."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Validated application settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_prefix="NERVSTACK_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- Execution & AWS Concurrency ---
    demo_mode: bool = False
    aws_regions: list[str] = Field(default_factory=lambda: ["us-east-1", "us-west-2"])
    max_concurrency: int = Field(default=16, ge=1, le=64)
    max_worker_threads: int = Field(default=16, ge=1, le=64)
    metric_cache_ttl_minutes: int = Field(default=30, ge=0, le=1440)
    lookback_days: int = Field(default=30, ge=7, le=90)

    # --- Storage & Lakehouse Paths ---
    data_dir: Path = Path("data/nervstack")
    duckdb_path: Path = Path("data/nervstack/nervstack.duckdb")
    parquet_dir: Path = Path("data/nervstack/lake")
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
