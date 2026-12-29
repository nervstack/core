"""Offline inventory shared by evidence and proposal regressions."""

import os

import pytest

from nervstack.config import get_settings
from nervstack.schemas import ResourceFinding, ResourceType


@pytest.fixture(autouse=True)
def isolated_operator(tmp_path, monkeypatch):
    """Never use operator AWS settings, policy, .env or storage while testing."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    for key in list(os.environ):
        if key.startswith(("AWS_", "NERVSTACK_")):
            monkeypatch.delenv(key)
    monkeypatch.setenv("AWS_CONFIG_FILE", os.devnull)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", os.devnull)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def gp2_volume() -> ResourceFinding:
    return ResourceFinding(
        resource_id="vol-data",
        resource_type=ResourceType.EBS_VOLUME,
        region="us-east-1",
        name="app-data-gp2",
        state="in-use",
        monthly_cost_usd=10,
        estimated_monthly_savings_usd=0,
        tags={
            "Name": "app-data-gp2",
            "Owner": "test-team",
            "Environment": "test",
            "NervStackReview": "gp3",
        },
        metadata={
            "volume_type": "gp2",
            "size_gb": 100,
            "iops": 300,
            "inventory_complete": True,
            "multi_attach": False,
            "attachment_state": "attached",
            "instance_id": "i-app",
            "instance_tags": {"Owner": "test-team", "Environment": "test"},
            "device": "/dev/sdf",
            "root_device": "/dev/xvda",
            "availability_zone": "us-east-1a",
            "instance_zone": "us-east-1a",
        },
    )
