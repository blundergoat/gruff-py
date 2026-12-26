"""Check the status and the complete hook report on the same project."""

import json
import re
from pathlib import Path

import pytest
from click.testing import CliRunner

from gruffpy.cli import main


def test_terminal_status_and_hook(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Retain valid findings on partial scans and apply reviewed counts in both commands.

    Args:
        tmp_path: Empty project for this run.
        monkeypatch: Switches the CLI to the project directory.

    Returns:
        None. Checks command results in place.
    """
    monkeypatch.chdir(tmp_path)

    def scan(expected: int, *args: str) -> str:
        """Run the CLI with empty standard input and check its exit.

        Args:
            expected: Required command exit code.
            args: Command and options.

        Returns:
            Captured terminal or machine output.
        """
        result = CliRunner().invoke(main, list(args), input="")
        assert result.exit_code == expected, result.output
        return result.output

    assert "Empty patch: no files checked." in scan(0, "analyse", "--diff", "-")
    assert "Status: empty selection" in scan(0, "summary", ".")
    broken = tmp_path / "broken.py"
    broken.write_text("def broken(:\n")
    for command in ("analyse", "summary"):
        failed = scan(2, command, ".")
        assert "Composite: n/a" in failed and "Status: failed" in failed, command
    (tmp_path / "valid.py").write_text("".join(f"def example_{index}(value):\n    return value\n\n" for index in range(11)))
    for command in ("analyse", "summary"):
        partial = scan(2, command, ".")
        assert "Status: partial" in partial and "docs.missing-function-docstring" in partial, command
    broken.unlink()
    hook = json.loads(scan(0, "hook", "."))
    assert sum(finding["ruleId"] == "docs.missing-function-docstring" for finding in hook["findings"]) == 11
    assert "Omitted: docs.missing-function-docstring · 1 more" in scan(1, "analyse", ".")
    scan(0, "analyse", "--generate-baseline")
    for command in ("analyse", "summary"):
        reviewed = scan(0, command, ".")
        assert "Status: complete" in reviewed, command
        assert re.search(r"Review: 0 active · (\d+) baselined \(grade excludes \1 ", reviewed), command
    baseline = tmp_path / "gruff-baseline.json"
    assert "0 baselined" in scan(0, "summary", "--no-baseline", ".")
    baseline.rename(tmp_path / "reviews.json")
    assert "grade excludes" in scan(0, "summary", "--baseline", "reviews.json", ".")
    baseline.write_text('{"schemaVersion":"gruff.baseline.v1"}')
    scan(2, "summary", ".")
