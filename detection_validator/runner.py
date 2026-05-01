from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .loader import load_rule_yaml, load_samples
from .matcher import match_event, has_unsupported_condition

_MANUAL_MARKER = "| MANUAL:"
_AGGREGATION_MANUAL = "aggregation"


@dataclass
class RuleResult:
    slug: str
    rule_path: Path
    status: str = "PENDING"          # PASS | FAIL | WARN | SKIP | ERROR
    conversion_clean: bool = True
    manual_warnings: list[str] = field(default_factory=list)
    malicious_matched: int = 0
    malicious_total: int = 0
    benign_matched: int = 0
    benign_total: int = 0
    error_message: str = ""


def run_rule(
    rule_path: Path,
    test_data_dir: Optional[Path],
    converter,
) -> RuleResult:
    slug = f"{rule_path.parent.name}/{rule_path.stem}"
    result = RuleResult(slug=slug, rule_path=rule_path)

    # ── Step 1: conversion check ──────────────────────────────────────────
    try:
        spl = converter.convert_file(rule_path)
    except Exception as e:
        result.status = "FAIL"
        result.conversion_clean = False
        result.error_message = f"conversion error: {e}"
        return result

    manual_lines = [
        line.strip().lstrip("*").lstrip().lstrip("|").strip()
        for line in spl.splitlines()
        if _MANUAL_MARKER in line
    ]
    result.manual_warnings = manual_lines

    # ── Step 2: load + parse rule YAML ───────────────────────────────────
    try:
        rule_yaml = load_rule_yaml(rule_path)
    except Exception as e:
        result.status = "ERROR"
        result.error_message = f"YAML parse error: {e}"
        return result

    # ── Step 3: skip aggregation rules ───────────────────────────────────
    if has_unsupported_condition(rule_yaml) or any(
        _AGGREGATION_MANUAL in w.lower() for w in manual_lines
    ):
        result.status = "SKIP"
        result.error_message = "aggregation condition — requires time window, skipping evaluation"
        return result

    # ── Step 4: load test data ────────────────────────────────────────────
    if test_data_dir is None or not test_data_dir.exists():
        result.status = "SKIP"
        result.error_message = "no test-data directory"
        return result

    try:
        malicious, benign = load_samples(test_data_dir)
    except Exception as e:
        result.status = "ERROR"
        result.error_message = f"failed to load samples: {e}"
        return result

    result.malicious_total = len(malicious)
    result.benign_total = len(benign)

    # ── Step 5: evaluate ─────────────────────────────────────────────────
    try:
        result.malicious_matched = sum(1 for e in malicious if match_event(rule_yaml, e))
        result.benign_matched = sum(1 for e in benign if match_event(rule_yaml, e))
    except Exception as e:
        result.status = "ERROR"
        result.error_message = f"evaluation error: {e}"
        return result

    # ── Step 6: assert ────────────────────────────────────────────────────
    malicious_ok = result.malicious_matched >= 1
    benign_ok = result.benign_matched == 0

    if not malicious_ok:
        # Detection gap always fails regardless of MANUAL: warnings
        result.status = "FAIL"
    elif not benign_ok and result.manual_warnings:
        # FPs present but MANUAL: warnings indicate the SPL adds filtering —
        # the Sigma rule is intentionally broad; FPs are expected here
        result.status = "WARN"
    elif malicious_ok and benign_ok:
        result.status = "WARN" if result.manual_warnings else "PASS"
    else:
        result.status = "FAIL"

    return result
