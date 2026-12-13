"""End-to-end CLI test for gitignore-aware source discovery."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from gruffpy.cli import main


def _write(path: Path, text: str = "") -> None:
    """Write text to a file, creating any missing parent directories.

    Args:
        path: File to create or overwrite.
        text: Content to write as UTF-8. Empty content creates an empty file or clears an existing one.

    Returns:
        None. Creates or overwrites the destination file.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _file_paths_in_report(output: str) -> set[str]:
    """Collect the file of every finding in a JSON report.

    Args:
        output: JSON text printed by ``analyse --format json``.

    Returns:
        The distinct finding file paths. An empty or missing findings list produces an empty set.
    """
    payload = json.loads(output)
    return {f["file"] for f in payload.get("findings", [])}


@pytest.fixture
def project_with_gitignored_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Tmp project: kept file is clean, ignored file has a known docstring finding.

    Args:
        tmp_path: Pytest-provided per-test directory.
        monkeypatch: Pytest monkeypatch fixture (used to ``chdir`` into the project).

    Returns:
        The temporary project root containing .gitignore, src/kept.py, and the ignored vendor/third_party.py.
    """
    monkeypatch.chdir(tmp_path)
    _write(tmp_path / ".gitignore", "vendor/\n")
    _write(tmp_path / "src" / "kept.py", '"""Kept module."""\n\nx = 1\n')
    _write(tmp_path / "vendor" / "third_party.py", "x = 1\n")
    return tmp_path


@pytest.mark.usefixtures("project_with_gitignored_finding")
def test_gitignored_file_does_not_appear_in_findings() -> None:
    """Leave findings in a gitignored ``vendor`` file out of a full-project report.

    Returns:
        None. Checks that the report omits the gitignored file from its finding paths.
    """
    result = CliRunner().invoke(
        main,
        ["analyse", "--format", "json", "--fail-on", "none", "--no-config", "."],
    )

    assert result.exit_code == 0, result.output
    paths = _file_paths_in_report(result.output)
    assert not any("vendor/third_party.py" in p for p in paths), paths


@pytest.mark.usefixtures("project_with_gitignored_finding")
def test_include_ignored_surfaces_gitignored_findings() -> None:
    """Report findings in the gitignored ``vendor`` file when ``--include-ignored`` is passed.

    Returns:
        None. Checks that the report includes a finding path for the gitignored file.
    """
    result = CliRunner().invoke(
        main,
        [
            "analyse",
            "--format",
            "json",
            "--fail-on",
            "none",
            "--no-config",
            "--include-ignored",
            ".",
        ],
    )

    assert result.exit_code == 0, result.output
    paths = _file_paths_in_report(result.output)
    assert any("vendor/third_party.py" in p for p in paths), paths


def test_project_without_gitignore_behaves_normally(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Report findings in an ordinary source file when the project has no ``.gitignore``.

    Args:
        tmp_path: Project root holding only ``src/app.py``, a module without a docstring.
        monkeypatch: Changes into the project so the ``.`` operand is the project root.

    Returns:
        None. Checks that analysis succeeds and reports a finding for src/app.py without a gitignore file.
    """
    monkeypatch.chdir(tmp_path)
    _write(tmp_path / "src" / "app.py", "x = 1\n")

    result = CliRunner().invoke(
        main,
        ["analyse", "--format", "json", "--fail-on", "none", "--no-config", "."],
    )

    assert result.exit_code == 0, result.output
    paths = _file_paths_in_report(result.output)
    assert any("src/app.py" in p for p in paths), paths


@pytest.mark.parametrize("command", ["analyse", "hook"])
def test_nested_package_keeps_ancestor_gitignore(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str) -> None:
    """Keep outer exclusions and inner negations when a package supplies its own reporting root.

    Args:
        tmp_path: Outer project with an ignored module that would fail parsing.
        monkeypatch: Launches the scan from the outer directory.
        command: Entry point that walks the package.

    Returns:
        None. Only the re-included module reports, unless the caller explicitly asks to scan the ignored file.
    """
    monkeypatch.chdir(tmp_path)
    _write(tmp_path / ".gitignore", "/pkg/*.py\n")
    _write(tmp_path / "pkg/pyproject.toml")
    _write(tmp_path / "pkg/.gitignore", "!keep.py\n")
    _write(tmp_path / "pkg/README.md")
    _write(tmp_path / "pkg/keep.py", "VALUE = 1\n")
    _write(tmp_path / "pkg/local.py", "def invalid(:\n")
    args = [command, "--format", "json", "--fail-on", "none", "--no-config"]
    runner = CliRunner()
    scan = runner.invoke(main, [*args, "pkg/"])
    assert scan.exit_code == 0, scan.output
    assert _file_paths_in_report(scan.stdout) == {"keep.py"}
    for operands in (["--include-ignored", "pkg/"], ["pkg/local.py"]):
        explicit = runner.invoke(main, [*args, *operands])
        assert explicit.exit_code == 2, explicit.output
        assert any(item["type"] == "parse-error" for item in json.loads(explicit.stdout)["diagnostics"])
