"""Verify how Gruff reports the built-in test-path skip.

Eligible findings in test, fixture and example files become audit counts, and production findings stay visible.
When a user enables the dangerous-function-call rule, its findings stay visible on test paths too.
"""

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from gruffpy.cli import main
from gruffpy.suppression.sensitive_exclusion_filter import is_built_in_test_path

_AWS_RULE = "sensitive-data.aws-access-key"

# Split so the fixtures never read as a credential to another scanner.
_SYNTHETIC_AWS_KEY = "AKIA" + "2222333344445555"


@pytest.fixture
def sample_key_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Write one AWS-shaped key into three test-path files and two production files.

    Args:
        tmp_path: Empty directory used as the project root for one test.
        monkeypatch: Fixture used to make that directory the process working directory.

    Returns:
        The project root the files were written into.
    """
    json_key = json.dumps({"accessKeyId": _SYNTHETIC_AWS_KEY}) + "\n"
    contents_by_path = {
        "Tests/Fixtures/keys.json": json_key,
        "examples/demo.json": json_key,
        "src/test_login.py": f"ACCESS_KEY_ID = {_SYNTHETIC_AWS_KEY!r}\n",
        "src/config.json": json_key,
        "src/latest.json": json_key,
    }
    for relative_path, contents in contents_by_path.items():
        (tmp_path / relative_path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / relative_path).write_text(contents)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _analyse(project_root: Path) -> dict[str, Any]:
    """Run ``analyse --format json`` over *project_root* and return the parsed report.

    Args:
        project_root: Project analysed with no config file and ``--fail-on none``.

    Returns:
        The parsed JSON report, after asserting that the command exited 0.
    """
    result = CliRunner().invoke(main, ["analyse", "--format", "json", "--fail-on", "none", "--no-config", str(project_root)])
    assert result.exit_code == 0, result.output
    payload: dict[str, Any] = json.loads(result.stdout)
    return payload


def test_test_path_class_skips_sensitive_findings_and_counts_them(sample_key_project: Path) -> None:
    """Skip a key in test, fixture and example files, count it per rule and file, and keep production code reporting.

    Args:
        sample_key_project: Key files in test and production paths, already the working directory.

    Returns:
        None; the assertions check retained findings, counts and audit-row contents.
    """
    payload = _analyse(sample_key_project)
    key_files = sorted(finding["file"] for finding in payload["findings"] if finding["ruleId"] == _AWS_RULE)
    built_in_rows = [row for row in payload["suppressions"] if row.get("source") == "built-in"]

    # The test substring in src/latest.json is not a path marker, so the file keeps reporting.
    assert key_files == ["src/config.json", "src/latest.json"]
    assert [(row["index"], row["paths"][0], row["rule"], row["suppressed"]) for row in built_in_rows] == [
        (0, "Tests/Fixtures/keys.json", _AWS_RULE, 1),
        (1, "examples/demo.json", _AWS_RULE, 1),
        (2, "src/test_login.py", _AWS_RULE, 1),
    ]
    # No audit row may carry matched value material (FAMILY-CONTRACT.md section 5).
    assert _SYNTHETIC_AWS_KEY not in json.dumps(built_in_rows)


def test_measured_security_rule_reports_on_test_paths_when_enabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Report opted-in dangerous calls and count skipped pickle findings in test and example files.

    Args:
        tmp_path: Directory populated with test, example and production modules and a rule-enabling config.
        monkeypatch: Fixture used to make that directory the working directory.

    Returns:
        None; the assertions check retained findings and suppression rows.
    """
    source = 'import pickle\n\ndef run(expression, data):\n    """Read both inputs."""\n    return eval(expression), pickle.loads(data)\n'
    for relative_path in ("src/probe/runner.py", "tests/test_runner.py", "examples/run_demo.py"):
        (tmp_path / relative_path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / relative_path).write_text(source)
    monkeypatch.chdir(tmp_path)

    rule = "security.dangerous-function-call"
    assert all(finding["ruleId"] != rule for finding in _analyse(tmp_path)["findings"])
    (tmp_path / ".gruff-py.yaml").write_text("schemaVersion: gruff-py.config.v0.1\nrules:\n  security.dangerous-function-call:\n    enabled: true\n")
    result = CliRunner().invoke(main, ["analyse", "--format", "json", "--fail-on", "none", "--config", ".gruff-py.yaml", str(tmp_path)])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    security_files = sorted(finding["file"] for finding in payload["findings"] if finding["ruleId"] == rule)
    security_rows = [row for row in payload["suppressions"] if row.get("source") == "built-in" and row["rule"].startswith("security.")]

    assert security_files == ["examples/run_demo.py", "src/probe/runner.py", "tests/test_runner.py"]
    assert [(row["rule"], row["paths"][0], row["suppressed"]) for row in security_rows] == [
        ("security.unsafe-pickle", "examples/run_demo.py", 1),
        ("security.unsafe-pickle", "tests/test_runner.py", 1),
    ]
    assert {row["reason"] for row in security_rows} == {
        "Test, fixture and example files exercise insecure calls on purpose, so security rules skip them by path."
    }


# `summary` takes no --fail-on: it reports rather than gates.
@pytest.mark.parametrize(
    "arguments",
    [
        pytest.param(["analyse", "--fail-on", "none", "--no-config"], id="analyse"),
        pytest.param(["summary", "--no-config"], id="summary"),
    ],
)
def test_the_skip_is_counted_on_text(sample_key_project: Path, arguments: list[str]) -> None:
    """A text surface that applies the skip prints its count, in the family wording.

    Args:
        sample_key_project: Key files in test and production paths, already the working directory.
        arguments: The command and flags under test, before the scan target.

    Returns:
        None; the assertions check the command exit and displayed count.
    """
    expected = f"builtInTestPath[examples/demo.json] {_AWS_RULE}: 1 ("

    result = CliRunner().invoke(main, [*arguments, str(sample_key_project)])

    assert result.exit_code == 0, result.output
    assert expected in result.stdout, f"{arguments[0]} text does not count the skip:\n{result.stdout}"


@pytest.mark.parametrize(
    ("path", "expected"),
    [("web/login.spec.mts", True), ("web/keys.test.cts", True), ("test_login.py", True), ("web/login.mts", False), ("web/login.spec.vue", False)],
)
def test_built_in_test_file_names_match_the_family_list(path: str, expected: bool) -> None:
    """Read the same test-file names as every port (FAMILY-CONTRACT.md section 13a), including gruff-ts's ``.mts`` and ``.cts`` scripts.

    Args:
        path: Project-relative finding path.
        expected: Whether the path names a test file.

    Returns:
        None; the assertion checks the classification.
    """
    assert is_built_in_test_path(path) is expected
