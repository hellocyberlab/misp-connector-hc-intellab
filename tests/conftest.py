import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def page() -> dict:
    """A Data API page made by HC IntelLab's own STIX builder."""
    return json.loads((FIXTURES / "data-api-page.json").read_text(encoding="utf-8"))
