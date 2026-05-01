"""
Integration tests — run against the real sigma-to-spl rules + detection-notes test-data.

These tests are skipped automatically when the sibling repos are not present
(e.g. isolated CI runs that only check out detection-validator).
"""

import pytest
from pathlib import Path

from detection_validator.config import load_validator_config, find_validator_config
from detection_validator.runner import run_rule

# Sibling repo roots (works both locally and in CI when checked out as siblings)
_HERE = Path(__file__).parent.parent
_SIGMA_TO_SPL = _HERE.parent / "sigma-to-spl"
_RULES_DIR = _SIGMA_TO_SPL / "rules"
_VALIDATOR_YML = _SIGMA_TO_SPL / "config" / "validator.yml"

def _sigma_to_spl_available() -> bool:
    if not _RULES_DIR.exists():
        return False
    try:
        import sigma_to_spl  # noqa: F401
        return True
    except ImportError:
        return False


pytestmark = pytest.mark.skipif(
    not _sigma_to_spl_available(),
    reason="sigma-to-spl sibling repo not installed (pip install -e ../sigma-to-spl)",
)


def _converter():
    from sigma_to_spl.config import default_config
    from sigma_to_spl.converter import Converter
    return Converter(default_config())


def _mapping():
    if _VALIDATOR_YML.exists():
        return load_validator_config(_VALIDATOR_YML)
    return {}


def _all_rule_paths():
    if not _RULES_DIR.exists():
        return []
    return sorted(_RULES_DIR.rglob("*.yml"))


@pytest.fixture(scope="module")
def converter():
    return _converter()


@pytest.fixture(scope="module")
def mapping():
    return _mapping()


@pytest.mark.parametrize("rule_path", _all_rule_paths(), ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_rule(rule_path: Path, converter, mapping):
    slug = f"{rule_path.parent.name}/{rule_path.stem}"
    td = mapping.get(slug) or mapping.get(rule_path.stem)
    result = run_rule(rule_path, td, converter)

    assert result.status != "ERROR", (
        f"{slug}: unexpected error — {result.error_message}"
    )
    assert result.status != "FAIL", (
        f"{slug}: "
        + (f"detection gap ({result.malicious_matched}/{result.malicious_total} malicious matched)"
           if result.malicious_matched == 0 and result.malicious_total > 0
           else f"false positive ({result.benign_matched}/{result.benign_total} benign matched)")
    )


def test_all_rules_have_test_data(mapping):
    """Every rule that is not explicitly excluded should have a test-data mapping."""
    if not _RULES_DIR.exists():
        pytest.skip("sigma-to-spl not present")

    # Slugs with null test_data in validator.yml are intentionally excluded
    intentionally_excluded = {slug for slug, path in mapping.items() if path is None}

    converter = _converter()
    missing = []
    for rule_path in _all_rule_paths():
        slug = f"{rule_path.parent.name}/{rule_path.stem}"
        if slug in intentionally_excluded:
            continue
        td = mapping.get(slug) or mapping.get(rule_path.stem)
        result = run_rule(rule_path, td, converter)
        if result.status == "SKIP" and "no test-data" in result.error_message:
            missing.append(slug)

    assert not missing, f"Rules missing test-data mapping in validator.yml:\n  " + "\n  ".join(missing)
