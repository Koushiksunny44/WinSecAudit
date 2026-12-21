import copy
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))


@pytest.fixture()
def sample_audit() -> dict:
    return json.loads((REPO_ROOT / "examples" / "sample_audit.json").read_text())


@pytest.fixture()
def earlier_audit() -> dict:
    return json.loads((REPO_ROOT / "examples" / "sample_audit_earlier.json").read_text())


@pytest.fixture()
def audit_factory(sample_audit):
    """Return a copy of the sample audit with control statuses overridden."""

    def make(**statuses: str) -> dict:
        audit = copy.deepcopy(sample_audit)
        for key, status in statuses.items():
            audit["controls"][key]["status"] = status
        return audit

    return make
