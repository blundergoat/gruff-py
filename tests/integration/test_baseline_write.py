"""End-to-end checks for replacement, receipts and exit gates on real Python files."""

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from gruffpy.cli import main


def test_coverage_loss_requires_force_but_a_repeat_and_deletion_do_not(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Preserve the full review until the user deliberately accepts a narrower set.

    Args:
        tmp_path: Disposable project directory.
        monkeypatch: Restore the launch directory after the command.

    Returns:
        None.
    """
    monkeypatch.chdir(tmp_path)
    config = "schemaVersion: gruff-py.config.v0.1\nrules:\n  size.function-length:\n    threshold: 2\n    severity: warning\n"
    (tmp_path / ".gruff-py.yaml").write_text(config)
    (tmp_path / "loose.yaml").write_text(config.replace("threshold: 2", "threshold: 80"))
    (tmp_path / "legacy.json").write_text(json.dumps({"schemaVersion": "gruff-py.baseline.v1", "findings": []}))
    for name in ("first", "second"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "orders.py").write_text("def calculate(value):\n    total = value + 1\n    total *= 2\n    return total\n")
    runner = CliRunner()
    save = ["analyse", "--generate-baseline", "reviews.json"]
    result = runner.invoke(main, save)
    assert result.exit_code == 0, result.output
    path = tmp_path / "reviews.json"
    before = path.read_bytes()
    for extra in (
        ["first"],
        ["first", "--migrate-baseline", "legacy.json"],
        ["--profile", "security"],
        ["--no-config"],
        ["--config", "loose.yaml"],
        ["--include-rule", "size.function-length"],
        ["--deep-scan-budget", "1:100000"],
    ):
        refused = runner.invoke(main, [*save, *extra])
        assert refused.exit_code == 2, refused.output
        assert "--force" in refused.output
        assert path.read_bytes() == before

    budget_path = tmp_path / "budget.json"
    budget_save = ["analyse", "--include-rule", "size.function-length", "--generate-baseline", budget_path.name]
    assert runner.invoke(main, budget_save).exit_code == 0
    reviewed = budget_path.read_bytes()
    assert len(json.loads(reviewed)["occurrences"]) == 2
    (tmp_path / ".gruff-py.yaml").write_text(config + "deepScanBudget:\n  enabled: true\n  maxLines: 1\n  maxBytes: 99\n")
    bounded = runner.invoke(main, [*budget_save, "--config", "loose.yaml"])
    assert bounded.exit_code == 2 and "--force" in bounded.output, bounded.output
    assert budget_path.read_bytes() == reviewed
    (tmp_path / ".gruff-py.yaml").write_text(config)

    for extra in (["first", "--force"], ["first"]):
        result = runner.invoke(main, [*save, *extra])
        assert result.exit_code == 0, result.output
    assert len(json.loads(path.read_bytes())["occurrences"]) < len(json.loads(before)["occurrences"])
    path.write_bytes(before)
    (tmp_path / "second/orders.py").unlink()
    refreshed = runner.invoke(main, save)
    assert refreshed.exit_code == 0, refreshed.output


def test_partial_method_scan_keeps_a_project_context_review(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A file-only scan skips empty production methods whose subclasses it cannot inspect.

    Args:
        tmp_path: Project with an empty method and a second module.
        monkeypatch: Restore the launch directory after the command.

    Returns:
        None.
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / "mail.py").write_text(
        '"""Mail backend."""\nclass Backend:\n    """Mail interface."""\n    def close(self):\n        """Close the backend."""\n        pass\n'
    )
    (tmp_path / "another.py").write_text('"""Another module."""\n')
    path = tmp_path / "reviews.json"
    runner = CliRunner()
    flags = ["--include-rule", "waste.empty-function", "--generate-baseline", path.name]
    assert runner.invoke(main, ["analyse", ".", *flags]).exit_code == 0
    reviewed = path.read_bytes()
    assert len(json.loads(reviewed)["occurrences"]) == 1
    refused = runner.invoke(main, ["analyse", "mail.py", *flags])
    assert refused.exit_code == 2 and "--force" in refused.output, refused.output
    assert path.read_bytes() == reviewed


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits and symlink support")
def test_refresh_through_a_link_preserves_target_permissions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise the real writer through a shared filename and preserve a read-only target on refusal.

    Args:
        tmp_path: Disposable project directory.
        monkeypatch: Restore the launch directory after the command.

    Returns:
        None.
    """
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "orders.py"
    source.write_text("def calculate(x):\n    return x + 1\n")
    target = tmp_path / "reviews.json"
    runner = CliRunner()
    assert runner.invoke(main, ["analyse", "--generate-baseline", target.name]).exit_code == 0
    before = target.read_bytes()
    target.chmod(0o640)
    link = tmp_path / "team.json"
    link.symlink_to(target.name)
    source.write_text("")
    save = ["analyse", "--generate-baseline", link.name, "--force"]
    assert runner.invoke(main, save).exit_code == 0
    assert link.is_symlink() and target.stat().st_mode & 0o777 == 0o640
    assert json.loads(target.read_bytes())["occurrences"] != json.loads(before)["occurrences"]
    target.chmod(0o444)
    if not os.access(target, os.W_OK):
        before = target.read_bytes()
        assert runner.invoke(main, save).exit_code == 2
        assert target.read_bytes() == before


def test_explicit_gate_ignores_saved_reviews_and_outside_reload_has_no_host_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An external file can be reused from a nested working directory.

    Args:
        tmp_path: Disposable project directory.
        monkeypatch: Restore the launch directory after the command.

    Returns:
        None.
    """
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "src/orders.py").write_text("def calculate(value):\n    return value + 1\n")
    monkeypatch.chdir(project / "src")
    path = tmp_path / "accepted.json"
    runner = CliRunner()
    result = runner.invoke(main, ["analyse", "--fail-on", "advisory", "--generate-baseline", str(path)])
    assert result.exit_code == 0, result.output
    assert "accepted," in result.stdout and f"--baseline {path}" in result.stdout
    read = runner.invoke(main, ["analyse", "--format", "json", "--baseline", str(path)])
    assert read.exit_code == 0, read.output
    loaded = json.loads(read.stdout)
    assert "path" not in loaded["baseline"]
    assert loaded["baseline"]["suppressedFindings"] > 0
    assert loaded["findings"] == []

    saved = runner.invoke(main, ["analyse", "--generate-baseline", "../reviews.json"])
    assert saved.exit_code == 0, saved.output
    assert "Load this file with --baseline ../reviews.json." in saved.stdout
    assert runner.invoke(main, ["analyse", "--baseline", "../reviews.json"]).exit_code == 0
