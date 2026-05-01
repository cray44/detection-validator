import json
from pathlib import Path

import yaml


def load_rule_yaml(rule_path: Path) -> dict:
    with open(rule_path) as f:
        return yaml.safe_load(f)


def load_samples(test_data_dir: Path) -> tuple[list[dict], list[dict]]:
    malicious = _load_events(test_data_dir / "malicious-sample.json")
    benign = _load_events(test_data_dir / "benign-sample.json")
    return malicious, benign


def _load_events(path: Path) -> list[dict]:
    with open(path) as f:
        data = json.load(f)
    return data if isinstance(data, list) else [data]
