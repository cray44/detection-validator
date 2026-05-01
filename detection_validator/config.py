from pathlib import Path

import yaml


def load_validator_config(config_path: Path) -> dict[str, Path | None]:
    """Parse validator.yml → {slug: test_data_path}.

    Slugs with null test_data are included with value None so callers can
    distinguish intentionally-excluded rules from unconfigured ones.
    """
    with open(config_path) as f:
        raw = yaml.safe_load(f)

    result: dict[str, Path | None] = {}
    config_dir = config_path.parent
    for slug, entry in (raw.get("rules") or {}).items():
        td = entry.get("test_data") if isinstance(entry, dict) else None
        if td:
            resolved = (config_dir / td).resolve()
            result[slug] = resolved
            result[Path(slug).name] = resolved  # index by bare stem too
        else:
            result[slug] = None  # explicitly excluded — no test data expected
    return result


def find_validator_config(start: Path) -> Path | None:
    """Walk up from *start* looking for config/validator.yml or validator.yml."""
    search = start if start.is_dir() else start.parent
    for directory in [search, search.parent, search.parent.parent]:
        for candidate in [directory / "config" / "validator.yml", directory / "validator.yml"]:
            if candidate.exists():
                return candidate
    return None
