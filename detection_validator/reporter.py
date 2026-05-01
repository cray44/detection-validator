from .runner import RuleResult


def format_results(results: list[RuleResult]) -> tuple[str, int]:
    """Returns (human-readable output, exit_code). Exit 0 = all pass/warn/skip."""
    lines: list[str] = []
    has_failure = False

    for r in results:
        lines.append(f"{r.status:<6}  {r.slug}")

        if r.status == "PASS":
            lines.append(f"         conversion: clean")
            lines.append(_sample_line(r))

        elif r.status == "WARN":
            lines.append(f"         conversion: clean")
            for w in r.manual_warnings:
                lines.append(f"         manual: {w}")
            if r.malicious_total:
                lines.append(_sample_line(r))
            if r.benign_matched > 0:
                lines.append(f"         benign FPs: {r.benign_matched}/{r.benign_total} — SPL additions handle these")

        elif r.status == "FAIL":
            has_failure = True
            if not r.conversion_clean:
                lines.append(f"         {r.error_message}")
            else:
                mal = f"{r.malicious_matched}/{r.malicious_total} matched"
                ben = f"{r.benign_matched}/{r.benign_total} matched"
                if r.malicious_matched == 0 and r.malicious_total > 0:
                    lines.append(f"         malicious: {mal}  <- detection gap")
                else:
                    lines.append(f"         malicious: {mal}")
                if r.benign_matched > 0:
                    lines.append(f"         benign:    {ben}  <- false positive")
                else:
                    lines.append(f"         benign:    {ben}")

        elif r.status in ("SKIP", "ERROR"):
            if r.status == "ERROR":
                has_failure = True
            lines.append(f"         {r.error_message}")

        lines.append("")

    total = len(results)
    passed = sum(1 for r in results if r.status in ("PASS", "WARN"))
    skipped = sum(1 for r in results if r.status == "SKIP")
    failed = sum(1 for r in results if r.status in ("FAIL", "ERROR"))
    lines.append(f"{passed}/{total} passed  {skipped} skipped  {failed} failed")

    return "\n".join(lines), (1 if has_failure else 0)


def _sample_line(r: RuleResult) -> str:
    return (
        f"         malicious: {r.malicious_matched}/{r.malicious_total} matched  "
        f"benign: {r.benign_matched}/{r.benign_total} matched"
    )
