"""Exercise both spellings of the Python rule through the CLI.

Existing projects may still use the old name in several places. Downstream consumers should see
one rule ID regardless of which spelling a user supplies.
"""

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from gruffpy.cli import main

_OLD = "security.error-suppression"
_CURRENT = "security.wide-exception-suppression"
_SOURCE = """import contextlib

with contextlib.suppress(Exception):
    close_stream()
"""


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Create one finding outside the test paths excluded by the rule.

    Args:
        tmp_path: Empty project root.
        monkeypatch: Runs the CLI from this root.

    Returns:
        Source file that triggers the advisory.
    """
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "stream.py"
    source.write_text(_SOURCE)
    return source


def _json(*args: str) -> dict[str, Any]:
    """Read one successful CLI response and check the entire output for the old ID.

    Args:
        args: Subcommand and options, including the output format.

    Returns:
        Parsed JSON or SARIF report.
    """
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 0, result.output
    assert _OLD not in result.stdout
    return json.loads(result.stdout)


@pytest.mark.parametrize("rule_id", [_OLD, _CURRENT])
@pytest.mark.usefixtures("project")
def test_rule_selection_and_output(rule_id: str) -> None:
    """Run or hide the same finding with either spelling and publish one current ID.

    Args:
        rule_id: Spelling supplied to the CLI.

    Returns:
        None. Checks rule details, execution and display filters, SARIF results and the generated baseline.
    """
    assert _json("list-rules", rule_id, "--format=json")["id"] == _CURRENT
    scan = ["analyse", ".", "--fail-on=none", "--include-rule", rule_id]
    report = _json(*scan, "--format=json", "--show-rule", rule_id)
    assert [finding["ruleId"] for finding in report["findings"]] == [_CURRENT]
    assert not _json(*scan, "--format=json", "--hide-rule", rule_id)["findings"]
    assert not _json(*scan, "--format=json", "--exclude-rule", rule_id)["findings"]
    sarif = _json(*scan, "--format=sarif")
    assert [result["ruleId"] for result in sarif["runs"][0]["results"]] == [_CURRENT]
    _json(*scan, "--format=json", "--generate-baseline=review.json")
    baseline = Path("review.json").read_text()
    assert _OLD not in baseline
    assert [entry["ruleId"] for entry in json.loads(baseline)["occurrences"]] == [_CURRENT]


@pytest.mark.parametrize("rule_id", [_OLD, _CURRENT])
def test_project_settings_and_suppressions(project: Path, rule_id: str) -> None:
    """Apply saved rule settings, selections, hook exclusions and inline directives to the same advisory.

    Args:
        project: Source file in the temporary project.
        rule_id: Spelling saved in the user's project.

    Returns:
        None. The advisory disappears only when the project disables or suppresses it.
    """
    config = Path(".gruff-py.yaml")
    selection = f"schemaVersion: gruff-py.config.v0.1\nselection:\n  rules: [{rule_id}]\n"
    scan = ["analyse", ".", "--strict-config", "--fail-on=none", "--format=json"]
    config.write_text(selection)
    assert [f["ruleId"] for f in _json(*scan)["findings"]] == [_CURRENT]
    hook = ["hook", project.name, "--format=json", "--fail-on=none", "--min-confidence=medium"]
    assert [f["ruleId"] for f in _json(*hook)["findings"]] == [_CURRENT]
    assert not _json(*hook, "--exclude-rule", rule_id)["findings"]
    config.write_text(selection + f"  excludeRules: [{rule_id}]\n")
    assert not _json(*scan)["findings"]
    config.write_text(selection + f"rules:\n  {rule_id}:\n    enabled: false\n")
    assert not _json(*scan)["findings"]
    config.write_text(selection)
    project.write_text(f"# gruff: disable-file={rule_id} -- Cleanup tolerates a closed stream.\n" + _SOURCE)
    suppressed = _json(*scan)
    assert not suppressed["findings"] and not suppressed["diagnostics"]
    project.write_text(_SOURCE)
    assert [f["ruleId"] for f in _json(*scan)["findings"]] == [_CURRENT]


@pytest.mark.usefixtures("project")
def test_unknown_rule_still_fails() -> None:
    """Reject a misspelling wherever the CLI validates a rule selector.

    Returns:
        None. Every failed command identifies the misspelled rule.
    """
    unknown = "security.error-suppression-typo"
    runner = CliRunner()
    for args in (["list-rules"], ["analyse", ".", "--include-rule"], ["analyse", ".", "--show-rule"]):
        result = runner.invoke(main, [*args, unknown])
        assert result.exit_code != 0 and unknown in result.output
