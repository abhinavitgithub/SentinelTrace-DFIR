"""Shared pytest fixtures generating isolated synthetic DFIR datasets."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.utils.synthetic_data_gen import generate_all


@pytest.fixture(scope="session")
def synthetic_case_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Create a fresh synthetic 5-stage attack dataset in a temporary directory."""
    case_dir = tmp_path_factory.mktemp("synthetic_data")
    generate_all(case_dir)
    return case_dir

