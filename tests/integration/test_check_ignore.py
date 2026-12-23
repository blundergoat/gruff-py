"""Check which paths the CLI excludes from analysis.

Compare the check-ignore verdict with the files analyse scans in the test project.
The fixtures also check the exit codes callers receive for an ignored path, a path they can scan, and a missing operand.
"""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from gruffpy.cli import main

_FLAGGABLE_MODULE = "import os\n\n\ndef process(a, b, c, d, e, f, g, h):\n    result = a + b\n    return result\n"
_DIFF_TOUCHING_IGNORED = "diff --git a/skipme/bad.py b/skipme/bad.py\n--- a/skipme/bad.py\n+++ b/skipme/bad.py\n@@ -0,0 +1 @@\n+import sys\n"


def _write(path: Path, text: str = "") -> None:
    """Write text to a file, creating any missing parent directories.

    Args:
        path: File to create or overwrite.
        text: UTF-8 content; empty by default.

    Returns:
        None; the file is created or overwritten in place.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Tmp project whose config ignores ``skipme/**`` over a findings-rich module.

    Args:
        tmp_path: Pytest-provided per-test directory.
        monkeypatch: Used to ``chdir`` into the project (analyse uses ``cwd``).

    Returns:
        Project root with ``.gruff-py.yaml``, an ignored ``skipme/bad.py``, and a kept file.
    """
    monkeypatch.chdir(tmp_path)
    _write(
        tmp_path / ".gruff-py.yaml",
        'schemaVersion: gruff-py.config.v0.1\npaths:\n  ignore:\n    - "skipme/**"\n',
    )
    _write(tmp_path / "skipme" / "bad.py", _FLAGGABLE_MODULE)
    _write(tmp_path / "src" / "kept.py", '"""Kept module."""\n\nx = 1\n')
    return tmp_path


@pytest.mark.usefixtures("project")
def test_control_ignored_file_is_flaggable_without_config() -> None:
    """Report findings in ``skipme/bad.py`` under ``--no-config`` with no ignore details, so the file is flaggable on its own.

    Returns:
        None; the assertions check findings and the absence of ignore details.
    """
    result = CliRunner().invoke(
        main,
        [
            "analyse",
            "--format",
            "json",
            "--fail-on",
            "none",
            "--no-baseline",
            "--no-config",
            "skipme/bad.py",
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert len(payload["findings"]) > 0
    assert payload["paths"]["details"] == []


@pytest.mark.usefixtures("project")
def test_analyse_explicit_ignored_arg_yields_no_findings_with_reason() -> None:
    """Return no findings for an explicitly named file that config ignores, and report its ``skipme/**`` pattern as the reason.

    Returns:
        None; the assertions check findings and the ignore reason.
    """
    result = CliRunner().invoke(
        main,
        ["analyse", "--format", "json", "--fail-on", "none", "--no-baseline", "skipme/bad.py"],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["findings"] == []
    assert payload["paths"]["details"] == [
        {
            "path": "skipme/bad.py",
            "reason": "config-ignore",
            "source": "config",
            "pattern": "skipme/**",
        }
    ]


@pytest.mark.usefixtures("project")
def test_analyse_diff_touching_ignored_file_yields_no_findings_with_reason() -> None:
    """Return no findings when a stdin diff touches only a config-ignored file, and list that file with a config source.

    Returns:
        None; the assertions check findings and ignored-path details.
    """
    result = CliRunner().invoke(
        main,
        ["analyse", "--format", "json", "--fail-on", "none", "--no-baseline", "--diff", "-"],
        input=_DIFF_TOUCHING_IGNORED,
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["findings"] == []
    assert any(detail["path"] == "skipme/bad.py" and detail["source"] == "config" for detail in payload["paths"]["details"])


@pytest.mark.usefixtures("project")
def test_include_ignored_still_honours_config_paths_ignore() -> None:
    """Keep ``paths.ignore`` in force under ``--include-ignored``: the configured file yields no findings and a config detail.

    Returns:
        None; the assertions check that the config ignore remains effective.
    """
    result = CliRunner().invoke(
        main,
        [
            "analyse",
            "--format",
            "json",
            "--fail-on",
            "none",
            "--no-baseline",
            "--include-ignored",
            "skipme/bad.py",
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["findings"] == []
    assert any(detail["source"] == "config" for detail in payload["paths"]["details"])


@pytest.mark.usefixtures("project")
def test_check_ignore_reports_config_match_and_non_match_as_json() -> None:
    """Report one JSON verdict per path: the ignored file with its config pattern, and the kept file with null source and pattern.

    Returns:
        None; the assertions check the command exit and JSON verdicts.
    """
    result = CliRunner().invoke(main, ["check-ignore", "--format", "json", "skipme/bad.py", "src/kept.py"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload == [
        {"path": "skipme/bad.py", "ignored": True, "source": "config", "pattern": "skipme/**"},
        {"path": "src/kept.py", "ignored": False, "source": None, "pattern": None},
    ]


@pytest.mark.usefixtures("project")
def test_check_ignore_exit_code_is_one_when_nothing_ignored() -> None:
    """Exit 1 from ``check-ignore`` when none of the named paths is ignored.

    Returns:
        None; the assertion checks the command exit.
    """
    result = CliRunner().invoke(main, ["check-ignore", "--format", "json", "src/kept.py"])

    assert result.exit_code == 1, result.output


@pytest.mark.usefixtures("project")
def test_check_ignore_exit_code_is_two_with_no_paths() -> None:
    """Exit 2 from ``check-ignore`` when no path is given.

    Returns:
        None; the assertion checks the usage exit.
    """
    result = CliRunner().invoke(main, ["check-ignore", "--format", "json"])

    assert result.exit_code == 2


@pytest.mark.usefixtures("project")
def test_check_ignore_shares_engine_with_analyse() -> None:
    """Report the same ``skipme/**`` pattern from ``check-ignore`` and from ``analyse`` for one ignored file.

    Returns:
        None; the assertions compare the reported ignore patterns.
    """
    check = CliRunner().invoke(main, ["check-ignore", "--format", "json", "skipme/bad.py"])
    analyse = CliRunner().invoke(
        main,
        ["analyse", "--format", "json", "--fail-on", "none", "--no-baseline", "skipme/bad.py"],
    )

    check_verdict = json.loads(check.output)[0]
    analyse_payload = json.loads(analyse.output)
    assert check_verdict["ignored"] is True
    assert check_verdict["pattern"] == "skipme/**"
    assert analyse_payload["paths"]["details"][0]["pattern"] == "skipme/**"


def test_ignored_tests_still_count_as_references_for_dead_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep a symbol used only from an ignored test tree out of dead-code findings, and report a truly unused one.

    The rule is opt-in, so a default run reports nothing from it and the configured run enables it.
    An ignored file whose name reports cannot show must not stop the configured run.

    Args:
        tmp_path: Temporary project root populated with a package, ignored test tree and rule config.
        monkeypatch: Used to ``chdir`` into the project so the scan is full-project.

    Returns:
        None; the assertions check default behavior and retained dead-code findings.
    """
    monkeypatch.chdir(tmp_path)
    _write(tmp_path / ".gruff-py.yaml", 'schemaVersion: gruff-py.config.v0.1\npaths:\n  ignore:\n    - "tests/**"\n')
    _write(tmp_path / "pkg" / "__init__.py", '"""Package."""\n')
    _write(
        tmp_path / "pkg" / "api.py",
        '"""API."""\n\n\ndef used_only_by_tests() -> int:\n    """Return one."""\n    return 1\n\n\n'
        'def used_by_nobody() -> int:\n    """Return two."""\n    return 2\n',
    )
    _write(tmp_path / "tests" / "test_api.py", "from pkg.api import used_only_by_tests\n\n\ndef test_one():\n    assert used_only_by_tests() == 1\n")

    # On POSIX this is one file name with a backslash in it.
    _write(tmp_path / "tests" / "odd\\name.py")

    default_run = CliRunner().invoke(main, ["analyse", "--format", "json", "--fail-on", "none", "--no-baseline"])
    _write(
        tmp_path / ".gruff-py.yaml",
        'schemaVersion: gruff-py.config.v0.1\npaths:\n  ignore:\n    - "tests/**"\n'
        "rules:\n  dead-code.exported-but-unreferenced:\n    enabled: true\n",
    )
    result = CliRunner().invoke(main, ["analyse", "--format", "json", "--fail-on", "none", "--no-baseline"])

    assert default_run.exit_code == 0, default_run.output
    assert all(finding["ruleId"] != "dead-code.exported-but-unreferenced" for finding in json.loads(default_run.output)["findings"])
    assert result.exit_code == 0, result.output
    dead = [finding for finding in json.loads(result.output)["findings"] if finding["ruleId"] == "dead-code.exported-but-unreferenced"]
    assert [finding["symbol"] for finding in dead] == ["used_by_nobody"]
    assert all(not finding["file"].startswith("tests/") for finding in json.loads(result.output)["findings"])


@pytest.mark.usefixtures("project")
def test_check_ignore_text_format_is_git_style_for_ignored_paths() -> None:
    """Print only ignored paths in text format, as one tab-separated path and ``config:`` pattern line, and exit 0.

    Returns:
        None; the assertions check the exit and exact text output.
    """
    result = CliRunner().invoke(main, ["check-ignore", "--format", "text", "skipme/bad.py", "src/kept.py"])

    assert result.exit_code == 0, result.output
    assert result.output == "skipme/bad.py\tconfig:skipme/**\n"


def test_check_ignore_from_a_subdirectory_reads_the_project_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Agree with analyse when launched from ``src``: both read the parent config, which ignores ``src/skip.py``.

    Args:
        tmp_path: Temporary project root holding the config and the ignored module.
        monkeypatch: Used to ``chdir`` into the project's ``src`` directory.

    Returns:
        None; the assertions check that check-ignore reports the file ignored and analyse scans nothing.
    """
    _write(tmp_path / ".gruff-py.yaml", 'schemaVersion: gruff-py.config.v0.1\npaths:\n  ignore:\n    - "src/skip.py"\n')
    _write(tmp_path / "src" / "skip.py", _FLAGGABLE_MODULE)
    monkeypatch.chdir(tmp_path / "src")

    verdict = CliRunner().invoke(main, ["check-ignore", "--format", "text", "skip.py"])
    scan = CliRunner().invoke(main, ["analyse", "--format", "json", "--fail-on", "none", "--no-baseline", "skip.py"])

    assert verdict.exit_code == 0, verdict.output
    assert verdict.output == "skip.py\tconfig:src/skip.py\n"
    assert scan.exit_code == 0, scan.output
    assert json.loads(scan.output)["findings"] == []
