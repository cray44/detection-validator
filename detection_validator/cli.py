import sys
from pathlib import Path
from typing import Optional

import click

from .config import load_validator_config, find_validator_config
from .reporter import format_results
from .runner import run_rule


def _get_converter(sigma_config: Optional[Path]):
    try:
        from sigma_to_spl.converter import Converter
        from sigma_to_spl.config import load_config, default_config
    except ImportError:
        click.echo(
            "error: sigma-to-spl is not installed.\n"
            "  pip install -e ../sigma-to-spl",
            err=True,
        )
        sys.exit(2)

    cfg = load_config(sigma_config) if sigma_config else default_config()
    return Converter(cfg)


@click.group()
def cli() -> None:
    pass


@cli.command()
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--test-data", "-t",
    type=click.Path(path_type=Path),
    default=None,
    help="Test-data directory (single rule only; overrides mappings).",
)
@click.option(
    "--config", "-c",
    "sigma_config",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="sigma-to-spl config YAML, e.g. corelight.yml (default: auto-discover).",
)
@click.option(
    "--mappings", "-m",
    "validator_config",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to validator.yml (default: auto-discover from rules directory).",
)
def test(
    path: Path,
    test_data: Optional[Path],
    sigma_config: Optional[Path],
    validator_config: Optional[Path],
) -> None:
    """Validate Sigma rule(s) against paired JSON test-data samples."""
    converter = _get_converter(sigma_config)

    mapping: dict[str, Path] = {}
    if test_data is None:
        cfg_path = validator_config or find_validator_config(path)
        if cfg_path:
            mapping = load_validator_config(cfg_path)

    rule_paths = [path] if path.is_file() else sorted(path.rglob("*.yml"))

    results = []
    for rule_path in rule_paths:
        td = test_data
        if td is None:
            slug = f"{rule_path.parent.name}/{rule_path.stem}"
            td = mapping.get(slug) or mapping.get(rule_path.stem)
        results.append(run_rule(rule_path, td, converter))

    output, exit_code = format_results(results)
    click.echo(output)
    sys.exit(exit_code)
