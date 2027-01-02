# gruff: disable-file=test-quality.loop-assertion-without-message -- finding ruleId names the row.
"""Pin the ``hook`` command's JSON payload that coding-agent hooks read and gate on.

Tests run ``hook`` through Click's ``CliRunner`` against a small fixture project, often a temporary Git repository.
They check the exit code and the payload's findings, baseline status, diagnostics and advertised capability map.

Covered paths include ``--diff`` with a Git base or a piped patch, baselines, suppression warnings and the ``--fail-on*`` gates.
"""

import ast
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from gruffpy.cli import main
from gruffpy.version import VERSION

_GIT = shutil.which("git")
_SEVERITIES = {"advisory", "warning", "error"}
# The capability set gruff.hook.v2 advertises. Every flag is on because the port implements every
# optional part of the contract; a consumer reads this map before choosing which flags to pass.
_ADVERTISED_SUPPORTS = {
    "baseline": True,
    "baselineV3": True,
    "changedRanges": True,
    "confidenceGate": True,
    "deepScanBudget": True,
    "diagnostics": True,
    "diff": True,
    "ignoreReport": True,
    "metadata": True,
    "newOnly": True,
    "scopeField": True,
    "sizeBandCrossings": True,
    "stableIdentity": True,
}
_SCOPES = {"line", "symbol", "file", "project"}
_REPO_ROOT = Path(__file__).resolve().parents[2]
_CODEX_HOOK_TIMEOUT_SECONDS = 90
_CODEX_PATCH_TOOL_MATCHER = "^apply_patch$"


def test_codex_registers_post_edit_quality_hook() -> None:
    """Check that the single Codex patch-tool handler names the quality hook and Node launcher and has the expected timeout and status text.

    Returns:
        None. Reads the Codex registration and checks the patch matcher and its command handler.
    """
    payload = json.loads((_REPO_ROOT / ".codex/hooks.json").read_text())

    post_tool_use = payload["hooks"]["PostToolUse"]
    assert len(post_tool_use) == 1
    # goat-flow owns this registration and matches Codex's patch tool, not the
    # Edit/Write tool names Claude uses.
    assert post_tool_use[0]["matcher"] == _CODEX_PATCH_TOOL_MATCHER
    handlers = post_tool_use[0]["hooks"]
    assert len(handlers) == 1
    handler = handlers[0]
    assert handler["type"] == "command"
    assert ".goat-flow/hooks/gruff-code-quality.mjs" in handler["command"]
    # The registration resolves the project root from the session directory.
    # It starts the Node launcher in that root to run the quality hook.
    assert ".goat-flow/hooks/run-hook.mjs" in handler["command"]
    assert handler["timeout"] == _CODEX_HOOK_TIMEOUT_SECONDS
    assert handler["statusMessage"] == "gruff code quality"


@pytest.mark.parametrize("args", [["hook", "--capabilities"], ["hook", "--capabilities", "--format", "json"]])
def test_quick_capabilities_match_click(args: list[str]) -> None:
    """Compare each shortcut with the full command, including whitespace and exit status.

    Args:
        args: Exact command accepted by the fast path.

    Returns:
        None. The subprocess exercises the real module entry point.
    """
    full = CliRunner().invoke(main, args)
    quick = subprocess.run([sys.executable, "-m", "gruffpy", *args], capture_output=True, check=False)

    assert quick.returncode == full.exit_code == 0
    assert quick.stderr == b""
    assert quick.stdout == full.output.encode().replace(b"\n", os.linesep.encode())


def test_hook_capabilities_advertise_contract() -> None:
    """Advertise ``gruff.hook.v2``, this analyser's name and version, every supported feature, the flag names and free flag order.

    Returns:
        None. Checks the contract fields in the hook's capability response.
    """
    result = CliRunner().invoke(main, ["hook", "--capabilities", "--format", "json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["contractVersion"] == "gruff.hook.v2"
    assert payload["analyzer"] == {"name": "gruff-py", "version": VERSION}
    assert payload["supports"] == _ADVERTISED_SUPPORTS
    assert payload["flags"] == {
        "baseline": "--baseline",
        "changedRanges": "--changed-ranges",
        "deepScanBudget": "--deep-scan-budget",
        "diff": "--diff",
        "failOnDiagnostics": "--fail-on-diagnostics",
        "minConfidence": "--min-confidence",
        "sizeBandCrossings": "--report-size-crossings",
    }
    assert payload["flagOrder"] == "any"


def test_hook_changed_ranges_omit_file_scope_and_keep_line_scope(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Drop the file-length finding when changed ranges are given, with a positive suppressed count, while a changed line keeps a line-scoped finding.

    Without changed ranges, the same module reports file length with file scope.

    Args:
        tmp_path: Project root holding a rule config and a 1,011-line module with an unverified request on line 500.
        monkeypatch: Changes into the project so the relative module and config paths resolve.

    Returns:
        None. Compares scoped and full hook findings and checks the suppression count for both changed ranges.
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".gruff-py.yaml").write_text(
        "schemaVersion: gruff-py.config.v0.1\nrules:\n  security.disabled-ssl-verification:\n    enabled: true\n"
    )
    src = tmp_path / "src"
    src.mkdir()
    sample = src / "sample.py"
    _write_long_file_with_unverified_request(sample, request_line=500, total_lines=1010)

    scoped = _hook("--config", ".gruff-py.yaml", "--changed-ranges", "500-500", "src/sample.py")
    anchor = _hook("--config", ".gruff-py.yaml", "--changed-ranges", "1-1", "src/sample.py")
    full = _hook("--config", ".gruff-py.yaml", "src/sample.py")

    scoped_rules = {finding["ruleId"]: finding for finding in scoped["findings"]}
    anchor_rules = {finding["ruleId"]: finding for finding in anchor["findings"]}
    full_rules = {finding["ruleId"]: finding for finding in full["findings"]}

    assert "size.file-length" not in scoped_rules
    assert "size.file-length" not in anchor_rules
    assert scoped["suppressed"]["count"] >= 1
    assert anchor["suppressed"]["count"] >= 1
    assert scoped_rules["security.disabled-ssl-verification"]["scope"] == "line"
    assert full_rules["size.file-length"]["scope"] == "file"
    assert "suppressed" in full


def test_hook_findings_have_contract_fields_and_threshold_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Give every hook finding a remediation, a known severity and scope, a stable identity, metadata and complete threshold fields where present.

    Args:
        tmp_path: Project root holding a 1,011-line module with an unverified request on line 10.
        monkeypatch: Changes into the project so the relative module path resolves.

    Returns:
        None. Checks required hook finding fields and validates threshold metadata when present.
    """
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "src"
    src.mkdir()
    _write_long_file_with_unverified_request(src / "sample.py", request_line=10, total_lines=1010)

    payload = _hook("--no-config", "src/sample.py")

    assert payload["findings"]
    for finding in payload["findings"]:
        assert finding["remediation"]
        assert finding["severity"] in _SEVERITIES
        assert finding["scope"] in _SCOPES
        assert finding["stableIdentity"]
        assert finding["metadata"] is not None
        metadata = finding["metadata"]
        if "threshold" in metadata:
            assert metadata["measured"] is not None
            assert metadata["threshold"] is not None
            assert metadata["unit"]
            assert metadata["direction"] in {"above", "below"}


def test_hook_stable_identity_survives_line_shift_and_measured_value_change(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep a finding's stable identity while its fingerprint changes, both when an inserted line moves it and when its measured length grows.

    Args:
        tmp_path: Project root holding a rule config, a one-line unverified request module and a long module rewritten ten lines longer.
        monkeypatch: Changes into the project so the relative module and config paths resolve.

    Returns:
        None. Checks identities and fingerprints before and after a line shift and a file-length increase.
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".gruff-py.yaml").write_text(
        "schemaVersion: gruff-py.config.v0.1\nrules:\n  security.disabled-ssl-verification:\n    enabled: true\n"
    )
    src = tmp_path / "src"
    src.mkdir()

    line_file = src / "line.py"
    line_file.write_text('value = requests.get("https://example.com", verify=False)\n')
    before_shift = _finding_by_rule(_hook("--config", ".gruff-py.yaml", "src/line.py"), "security.disabled-ssl-verification")
    line_file.write_text("# inserted\n" + line_file.read_text())
    after_shift = _finding_by_rule(_hook("--config", ".gruff-py.yaml", "src/line.py"), "security.disabled-ssl-verification")

    assert before_shift["stableIdentity"] == after_shift["stableIdentity"]
    assert before_shift["fingerprint"] != after_shift["fingerprint"]

    metric_file = src / "metric.py"
    _write_long_file(metric_file, total_lines=1010)
    before_growth = _finding_by_rule(_hook("--no-config", "src/metric.py"), "size.file-length")
    _write_long_file(metric_file, total_lines=1020)
    after_growth = _finding_by_rule(_hook("--no-config", "src/metric.py"), "size.file-length")

    assert before_growth["stableIdentity"] == after_growth["stableIdentity"]
    assert before_growth["fingerprint"] != after_growth["fingerprint"]


def test_hook_baseline_new_only_uses_stable_identity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Hide a baselined file-length finding after the module grows, yet report one the module newly crosses the threshold for.

    Both outcomes hold with and without a changed range, and the grown module's changed-range run reports at least one suppressed finding.

    Args:
        tmp_path: Project root holding the rewritten module and the hook baseline generated from it.
        monkeypatch: Changes into the project so baseline generation and the hook scan its ``src`` folder.

    Returns:
        None. Checks hook findings against both baselines, with and without a changed range.
    """
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "src"
    src.mkdir()
    sample = src / "sample.py"
    baseline_path = tmp_path / "hook-baseline.json"

    _write_long_file(sample, total_lines=1010)
    _generate_baseline(baseline_path)
    _write_long_file(sample, total_lines=1020)
    grown = _hook("--no-config", "--baseline", str(baseline_path), "src/sample.py")
    grown_with_changed_range = _hook(
        "--no-config",
        "--changed-ranges",
        "500-500",
        "--baseline",
        str(baseline_path),
        "src/sample.py",
    )
    assert "size.file-length" not in _rule_ids(grown)
    assert "size.file-length" not in _rule_ids(grown_with_changed_range)
    assert grown_with_changed_range["suppressed"]["count"] >= 1

    _write_long_file(sample, total_lines=900)
    _generate_baseline(baseline_path)
    _write_long_file(sample, total_lines=1010)
    newly_crossed = _hook("--no-config", "--baseline", str(baseline_path), "src/sample.py")
    newly_crossed_with_changed_range = _hook(
        "--no-config",
        "--changed-ranges",
        "500-500",
        "--baseline",
        str(baseline_path),
        "src/sample.py",
    )
    assert "size.file-length" in _rule_ids(newly_crossed)
    assert "size.file-length" in _rule_ids(newly_crossed_with_changed_range)


def test_hook_baseline_with_no_findings_is_accepted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Accept a valid v3 baseline with no occurrences, exit 0 and report the module's unverified request as new.

    Args:
        tmp_path: Project root holding a rule config, a one-line unverified request module and an empty v3 baseline.
        monkeypatch: Changes into the project so the relative module and config paths resolve.

    Returns:
        None. Checks the hook's exit status and findings when the baseline contains no occurrences.
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".gruff-py.yaml").write_text(
        "schemaVersion: gruff-py.config.v0.1\nrules:\n  security.disabled-ssl-verification:\n    enabled: true\n"
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "sample.py").write_text('value = requests.get("https://example.com", verify=False)\n')
    clean_baseline = tmp_path / "clean-baseline.json"
    clean_baseline.write_text(
        json.dumps(
            {
                "schemaVersion": "gruff.baseline.v3",
                "toolLanguage": "py",
                "generatedAt": "2026-09-06T00:00:00+00:00",
                "occurrences": [],
                "sensitive": {"counted": 0},
            }
        )
    )

    result = _invoke_hook("--config", ".gruff-py.yaml", "--baseline", str(clean_baseline), "src/sample.py")

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["run"]["baseline"] == {"applied": True, "schemaVersion": "gruff.baseline.v3", "path": "clean-baseline.json"}
    # Nothing existed in the clean base, so a newly added finding is surfaced.
    assert "security.disabled-ssl-verification" in _rule_ids(payload)
    assert "docs.missing-readme" in _rule_ids(payload)
    for operand in ("src/sample.py", "src", "."):
        ranged = _hook("--baseline", str(clean_baseline), "--changed-ranges", "1", operand)
        assert "security.disabled-ssl-verification" in _rule_ids(ranged)
        assert "docs.missing-readme" not in _rule_ids(ranged)


def test_hook_baseline_refuses_a_document_that_is_not_a_v3_baseline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject an analysis report supplied as a baseline with a fatal diagnostic that mentions --migrate-baseline.

    Args:
        tmp_path: Temporary project the scan runs in.
        monkeypatch: Fixture used to make that project the working directory.

    Returns:
        None. Checks the hook's exit code and diagnostic when given the analysis report.
    """
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "src"
    src.mkdir()
    sample = src / "sample.py"
    _write_long_file(sample, total_lines=1010)

    analysis = CliRunner().invoke(
        main,
        [
            "analyse",
            "--format",
            "json",
            "--fail-on",
            "none",
            "--no-baseline",
            "--no-config",
            "src/sample.py",
        ],
    )
    assert analysis.exit_code == 0, analysis.output
    baseline_path = tmp_path / "analysis-baseline.json"
    baseline_path.write_text(analysis.output)

    result = _invoke_hook("--no-config", "--baseline", str(baseline_path), "src/sample.py")

    assert result.exit_code == 2, result.output
    assert "--migrate-baseline" in result.output
    assert '"severity": "fatal"' in result.output


@pytest.mark.skipif(_GIT is None, reason="git is required for hook --diff conformance")
def test_hook_diff_new_only_uses_stable_identity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Report new file-length findings against HEAD even when the configured display floor hides them.

    Skipped when ``git`` is not on the path.

    Args:
        tmp_path: Git repository whose module is committed under, then over, the length threshold.
        monkeypatch: Changes into the repository so git and the hook run there.

    Returns:
        None. Checks the hook's diff report against HEAD before and after the length finding enters the committed base.
    """
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "src"
    src.mkdir()
    sample = src / "sample.py"
    _git("init")
    _git("config", "user.email", "test@example.com")
    _git("config", "user.name", "Test User")
    (tmp_path / ".gruff-py.yaml").write_text("schemaVersion: gruff-py.config.v0.1\nminimumSeverity: error\n")

    _write_long_file(sample, total_lines=900)
    _git("add", ".")
    _git("commit", "-m", "base under threshold")
    _write_long_file(sample, total_lines=1010)
    newly_crossed = _hook("--diff", "HEAD", "src/sample.py")
    assert "size.file-length" in _rule_ids(newly_crossed)

    _git("add", ".")
    _git("commit", "-m", "base over threshold")
    _write_long_file(sample, total_lines=1020)
    grown = _hook("--diff", "HEAD", "src/sample.py")
    assert "size.file-length" not in _rule_ids(grown)


def test_hook_size_crossings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Check an already oversized function at and below the upper boundary and refuse a missing base.

    Args:
        tmp_path: Isolated Git project.
        monkeypatch: Runs the hook inside that project.

    Returns:
        None. Checks refusal diagnostics and the measured crossing.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    flag = "--report-size-crossings"
    for options, kind in [
        ([], "usage-error"),
        (["--diff", "-"], "usage-error"),
        (["--diff", "HEAD~1..HEAD"], "usage-error"),
        (["--diff", "HEAD...topic"], "usage-error"),
        (["--diff", "HEAD^!"], "usage-error"),
        (["--diff", "HEAD^@"], "usage-error"),
        (["--diff", "HEAD^-"], "usage-error"),
        (["--diff", "HEAD^-1"], "usage-error"),
        (["--diff", "HEAD^-12"], "usage-error"),
        (["--diff", "staged", "--diff", "HEAD"], "usage-error"),
        (["--diff=HEAD", "--diff=staged"], "usage-error"),
        (["--diff", "working-tree"], "changed-region"),
    ]:
        result = CliRunner().invoke(main, ["hook", flag, *options])
        assert result.exit_code == 2
        payload = json.loads(result.stdout)
        assert payload["findings"] == []
        assert [row["type"] for row in payload["diagnostics"]] == [kind]

    sample = tmp_path / "growth.py"
    prefix = "def grow(value: int) -> int:\n"
    sample.write_text(prefix + "    value += 1\n" * 110 + "    return value\n")
    client = tmp_path / "client.py"
    client.write_text(
        "class Client:\n    def __init__(self) -> None:\n        self.__key = 1\n\n    def token(self) -> int | None:\n        return self.__key\n"
    )
    _git("add", "growth.py", "client.py")
    _git("-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "-m", "lower band")
    # Git's terminal colours must never hide a changed file from the patch parser.
    _git("config", "color.ui", "always")
    # The definition and return each count as one line. Only the 150-line version reaches the upper band.
    for lines in (149, 150):
        sample.write_text(prefix + "    value += 1\n" * (lines - 2) + "    return value\n")
        args = ("--diff", "HEAD", "growth.py")
        assert "size.function-length" not in _rule_ids(_hook(*args))
        for mode in ("HEAD", "working-tree"):
            rows = [row for row in _hook(flag, "--diff", mode, "growth.py")["findings"] if row["ruleId"] == "size.function-length"]
            assert [row["metadata"]["measured"] for row in rows] == ([150] if lines == 150 else [])

    # Removing the only read leaves the assignment unused. The option must keep that finding although its line was not edited.
    # A hook sees only the changed file, so the attribute needs two underscores: no other file can read it.
    client.write_text(client.read_text().replace("return self.__key", "return None"))
    ordinary = _hook("--diff", "HEAD", "client.py")
    assert "dead-code.unused-private-attribute" in _rule_ids(ordinary)
    assert _hook(flag, "--diff", "HEAD", "client.py")["findings"] == ordinary["findings"]


@pytest.mark.skipif(_GIT is None, reason="git is required for size comparisons")
def test_size_comparison_keeps_untracked_files_and_rejects_ambiguous_refs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep an untracked file's first size violation visible and reject a ref shared by a branch and a tag.

    Args:
        tmp_path: Git project with a new oversized function.
        monkeypatch: Runs the hook inside that project.

    Returns:
        None. Both HEAD and working-tree report the violation with exit 1. An ambiguous ref produces a changed-region diagnostic and exit 2.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    _git("-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "--allow-empty", "-m", "base")
    # The accented name exposes Git path quoting when the hook lists untracked files.
    (tmp_path / "café.py").write_text("def grow(value: int) -> int:\n" + "    value += 1\n" * 148 + "    return value\n")
    flag = "--report-size-crossings"
    for mode in ("HEAD", "working-tree"):
        result = _invoke_hook(flag, "--diff", mode, "--fail-on", "error", ".")
        assert result.exit_code == 1, result.output
        row = _finding_by_rule(json.loads(result.stdout), "size.function-length")
        assert row["metadata"]["measured"] == 150

    _git("branch", "same")
    _git("tag", "same")
    _git("config", "core.warnAmbiguousRefs", "false")
    refused = _invoke_hook(flag, "--diff", "same", ".")
    assert refused.exit_code == 2
    assert json.loads(refused.stdout)["diagnostics"][0]["type"] == "changed-region"


def test_hook_missing_source_is_fatal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Return exit 2 and a parseable fatal diagnostic for a missing scan operand.

    Args:
        tmp_path: Working directory without the requested file.
        monkeypatch: Changes to the fixture project.
    """
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(main, ["hook", "--no-config", "missing.py"])

    assert result.exit_code == 2, result.output
    payload = json.loads(result.stdout)
    assert payload["diagnostics"][0]["severity"] == "fatal"
    assert payload["findings"] == []


@pytest.mark.skipif(_GIT is None, reason="git is required for hook --diff conformance")
def test_hook_diff_new_only_keeps_each_occurrence_beyond_the_base_count(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Report the second ``random.randint`` token while the base still holds only the first.

    Both lines carry one hook key, because ``security.insecure-random`` names no symbol and states the same message.
    One base occurrence covers the first line. With both in the base, changing the second call's argument adds no new insecure-random finding.

    Args:
        tmp_path: Repository root holding the token module.
        monkeypatch: Moves the working directory into the repository.

    Returns:
        None. Checks the reported lines for both the surplus and equal occurrence counts.
    """
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "src"
    src.mkdir()
    module = src / "tokens.py"
    _git("init")
    _git("config", "user.email", "test@example.com")
    _git("config", "user.name", "Test User")
    module.write_text('"""Token helpers."""\n\nimport random\n\ntoken = random.randint(0, 9)\n')
    _git("add", ".")
    _git("commit", "-m", "base with one insecure token")

    module.write_text('"""Token helpers."""\n\nimport random\n\ntoken = random.randint(0, 9)\nsecret_key = random.randint(0, 9)\n')
    surplus = _hook("--no-config", "--diff", "HEAD", "src/tokens.py")
    _git("add", ".")
    _git("commit", "-m", "base with two insecure tokens")
    module.write_text('"""Token helpers."""\n\nimport random\n\ntoken = random.randint(0, 9)\nsecret_key = random.randint(0, 99)\n')
    equal = _hook("--no-config", "--diff", "HEAD", "src/tokens.py")

    assert [finding["line"] for finding in surplus["findings"] if finding["ruleId"] == "security.insecure-random"] == [6]
    assert [finding["line"] for finding in equal["findings"] if finding["ruleId"] == "security.insecure-random"] == []


@pytest.mark.parametrize("bad_range", ["abc", "5-2"])
def test_hook_rejects_malformed_changed_ranges(
    bad_range: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exit 2 for a changed range that is not numeric or whose end precedes its start.

    Args:
        bad_range: Malformed range; the cases cover non-numeric text and a reversed range.
        tmp_path: Project root holding a one-line module that calls ``eval``.
        monkeypatch: Changes into the project so the relative module path resolves.

    Returns:
        None. Checks the hook's exit code for each malformed range.
    """
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "src"
    src.mkdir()
    (src / "sample.py").write_text('value = eval("1")\n')

    result = _invoke_hook("--no-config", "--changed-ranges", bad_range, "src/sample.py")

    assert result.exit_code == 2, result.output


def test_hook_flags_parse_before_and_after_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Produce the same JSON payload, exiting 0, whether the hook's flags come before or after the path.

    Args:
        tmp_path: Project root holding a one-line module that calls ``eval``.
        monkeypatch: Changes into the project so the relative module path resolves.

    Returns:
        None. Checks both exit codes and compares the JSON responses across the two flag positions.
    """
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "src"
    src.mkdir()
    (src / "sample.py").write_text('value = eval("1")\n')

    before = _invoke_hook("--no-config", "--changed-ranges", "1-1", "src/sample.py")
    after = _invoke_hook("src/sample.py", "--no-config", "--changed-ranges", "1-1")

    assert before.exit_code == 0, before.output
    assert after.exit_code == 0, after.output
    assert json.loads(before.output) == json.loads(after.output)


def test_hook_exits_zero_with_findings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exit 0 from the hook while it reports findings.

    Args:
        tmp_path: Project root holding a one-line module that calls ``eval``.
        monkeypatch: Changes into the project so the relative module path resolves.

    Returns:
        None. Checks that the hook exits successfully while reporting at least one finding.
    """
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "src"
    src.mkdir()
    (src / "sample.py").write_text('value = eval("1")\n')

    result = _invoke_hook("--no-config", "src/sample.py")

    payload = json.loads(result.output)
    assert result.exit_code == 0, result.output
    assert payload["findings"]


def test_hook_exclude_rule_removes_finding_from_payload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Remove an excluded rule's finding from a hook payload that reports it without the flag.

    Args:
        tmp_path: Project root holding a config that enables TLS-verification findings and a one-line module that disables TLS verification.
        monkeypatch: Changes into the project so the relative module and config paths resolve.

    Returns:
        None. Checks whether the TLS-verification rule appears in the hook reports with and without the exclusion flag.
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".gruff-py.yaml").write_text(
        "schemaVersion: gruff-py.config.v0.1\nrules:\n  security.disabled-ssl-verification:\n    enabled: true\n"
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "sample.py").write_text('value = requests.get("https://example.com", verify=False)\n')

    full = _hook("--config", ".gruff-py.yaml", "src/sample.py")
    excluded = _hook(
        "--config",
        ".gruff-py.yaml",
        "--exclude-rule",
        "security.disabled-ssl-verification",
        "src/sample.py",
    )

    assert "security.disabled-ssl-verification" in _rule_ids(full)
    assert "security.disabled-ssl-verification" not in _rule_ids(excluded)


def test_hook_exclude_rule_accepts_repeated_and_csv_values(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Report none of the three rules named through repeated and comma-separated ``--exclude-rule`` values.

    Args:
        tmp_path: Project root holding a one-line module that disables TLS verification.
        monkeypatch: Changes into the project so the relative module path resolves.

    Returns:
        None. Checks that the hook reports none of the rules named through the two exclusion flags.
    """
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "src"
    src.mkdir()
    (src / "sample.py").write_text('value = requests.get("https://example.com", verify=False)\n')

    payload = _hook(
        "--no-config",
        "--exclude-rule",
        "security.disabled-ssl-verification,docs.missing-module-docstring",
        "--exclude-rule",
        "docs.missing-readme",
        "src/sample.py",
    )

    assert _rule_ids(payload).isdisjoint(
        {
            "security.disabled-ssl-verification",
            "docs.missing-module-docstring",
            "docs.missing-readme",
        }
    )


def test_hook_publishes_nonfatal_bounded_deep_scan_diagnostic(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Check that the CLI-budget payload reports a non-fatal bounded-deep-scan diagnostic and the AWS key rule, with the synthetic key absent.

    The payload has no TLS-verification finding for the module's unverified request.

    Args:
        tmp_path: Project root holding ``large.py``, which assigns a synthetic AWS key and sends a request without TLS verification.
        monkeypatch: Changes into the project so the relative module path resolves.

    Returns:
        None. Checks the budget diagnostic, the reported rules and the absence of the synthetic key from the JSON payload.
    """
    monkeypatch.chdir(tmp_path)
    aws_key = "AKIA" + "1234567890ABCDEF"
    (tmp_path / "large.py").write_text(f"AWS_KEY = {aws_key!r}\nresult = requests.get('https://example.com', verify=False)\n")

    payload = _hook(
        "--no-config",
        "--deep-scan-budget",
        "1:10000",
        "large.py",
    )

    assert payload["diagnostics"][0]["type"] == "bounded-deep-scan"
    assert payload["diagnostics"][0]["invalidatesRun"] is False
    assert "override=cli" in payload["diagnostics"][0]["message"]
    assert "sensitive-data.aws-access-key" in _rule_ids(payload)
    assert "security.disabled-ssl-verification" not in _rule_ids(payload)
    assert aws_key not in json.dumps(payload)


def test_hook_reports_ignored_paths_and_config_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Report a config-ignored path with no findings, then exit 2 with an error object when the config lacks its schema version.

    The error names ``schemaVersion`` and the ``migrate-config`` command, not ``init --force``, and carries a remediation.

    Args:
        tmp_path: Project root whose config first ignores one of two ``eval`` modules and is then rewritten without a schema version.
        monkeypatch: Changes into the project so the hook finds its config.

    Returns:
        None. Checks the ignored-path report and the error response produced after the config is rewritten.
    """
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "src"
    src.mkdir()
    (src / "ignored.py").write_text('value = eval("1")\n')
    (src / "sample.py").write_text('value = eval("1")\n')
    config = tmp_path / ".gruff-py.yaml"
    config.write_text("schemaVersion: gruff-py.config.v0.1\npaths:\n  ignore:\n    - src/ignored.py\n")

    ignored = _hook("src/ignored.py")
    assert ignored["ignored"]["paths"] == [{"path": "src/ignored.py", "source": "config", "pattern": "src/ignored.py"}]
    assert ignored["findings"] == []

    config.write_text("paths:\n  ignore: []\n")
    result = _invoke_hook("--format", "json", "src/sample.py")
    payload = json.loads(result.output)
    assert result.exit_code == 2, result.output
    assert payload["config"]["schemaOk"] is False
    # The error object lets hook consumers read the remediation separately from the diagnostic message.
    assert "schemaVersion" in payload["config"]["error"]["message"]
    assert "gruff-py migrate-config" in payload["config"]["error"]["message"]
    assert "init --force" not in payload["config"]["error"]["message"]
    assert payload["config"]["error"]["remediation"]


def test_hook_fail_on_new_blocks_ineligible_sensitive_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Exit 1 under ``hook --fail-on none --fail-on-new`` when a sensitive-data finding cannot be baselined.

    Args:
        tmp_path: Project root holding a module with a synthetic AWS access key and a generated baseline.
        monkeypatch: Changes into the project so hook resolves relative paths.

    Returns:
        None. Generates a baseline and checks that ``--fail-on-new`` exits 1 on the ineligible secret.
    """
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "src"
    src.mkdir()
    synthetic_key = "AKIA" + "Z7Q9M2X4K8L5N3P6"
    (src / "keys.py").write_text(f'"""Keys."""\nAWS_KEY = "{synthetic_key}"\n')
    baseline_path = tmp_path / "gruff-baseline.json"
    _generate_baseline(baseline_path)

    result = _invoke_hook("--no-config", "--baseline", str(baseline_path), "--fail-on", "none", "--fail-on-new", "--format", "json", "src/keys.py")
    payload = json.loads(result.output)

    assert result.exit_code == 1, result.output
    assert any(finding["baselineStatus"] == "notEligible" for finding in payload["findings"])


@pytest.mark.skipif(_GIT is None, reason="git binary not installed")
@pytest.mark.parametrize("mode", ["HEAD", "staged", "unstaged"])
def test_hook_diff_accepts_absolute_paths_and_gates_fail_on_new(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    """Use the selected Git base for absolute paths and let only the new occurrence reach ``--fail-on-new``.

    Args:
        tmp_path: Temporary git repository holding a module with one baseline shell-injection finding.
        monkeypatch: Changes into the temporary repository.
        mode: Selects HEAD explicitly, HEAD for the staged change, or the index for the unstaged change.

    Returns:
        None. Checks that pre-existing findings are subtracted for absolute paths and newly added findings exit 1 under ``--fail-on-new``.
        Staged mode also checks the exit-2 refusal when an unstaged edit sits on top of the staged file.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    _git("config", "user.email", "tests@example.invalid")
    _git("config", "user.name", "Tests")
    src = tmp_path / "src"
    src.mkdir()
    # The unstaged run also checks a non-ASCII file name, which Git escapes in diff headers by default.
    target = src / ("café.py" if mode == "unstaged" else "app.py")
    target.write_text('"""Server."""\napp.run(host="0.0.0.0")\n')
    _git("add", str(target))
    _git("commit", "-m", "initial")
    # The unstaged run diffs against the index, so staging this occurrence makes it pre-existing rather than new.
    if mode == "unstaged":
        target.write_text(target.read_text() + 'backup.run(host="0.0.0.0")\n')
        _git("add", str(target))

    args = ("--no-config", "--diff", mode, "--fail-on", "none", "--fail-on-new", "--format", "json", str(target))
    clean_result = _invoke_hook(*args)
    clean_payload = json.loads(clean_result.stdout)
    assert clean_result.exit_code == 0, clean_result.output
    assert clean_payload["findings"] == []

    # Unstaged mode only: respace the staged occurrence, which must still count as pre-existing; every mode then adds one new occurrence.
    content = target.read_text().replace('backup.run(host="0.0.0.0")', 'backup.run(host = "0.0.0.0")')
    target.write_text(content + 'worker.run(host="0.0.0.0")\n')
    # Staged mode diffs the index against HEAD, so the edit counts only once it is staged.
    if mode == "staged":
        _git("add", str(target))
    new_result = _invoke_hook(*args)
    new_payload = json.loads(new_result.stdout)
    assert new_result.exit_code == 1, new_result.output
    assert len(new_payload["findings"]) == 1
    assert new_payload["findings"][0]["baselineStatus"] is None
    assert new_payload["findings"][0]["line"] == len(target.read_text().splitlines())

    # The file on disk no longer matches the index, so the hook refuses with exit 2 and publishes no findings.
    if mode == "staged":
        target.write_text("# An unstaged edit.\n" + target.read_text())
        refused = _invoke_hook(*args)
        refused_payload = json.loads(refused.stdout)
        assert refused.exit_code == 2, refused.output
        assert [diagnostic["type"] for diagnostic in refused_payload["diagnostics"]] == ["changed-region"]
        assert refused_payload["findings"] == []


@pytest.mark.parametrize(
    ("rule_id", "message"),
    [
        ("waste.unused-parameter", "was retired in 0.6.0"),
        ("security.header-injection", "was retired in 0.7.0"),
        ("waste.unusd-parameter", "Unknown gruff rule id"),
    ],
    ids=["retired-in-0.6.0", "retired-in-0.7.0", "typo"],
)
def test_hook_warns_about_unknown_suppression_rules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rule_id: str, message: str) -> None:
    """Let a stale directive remain visible while the hook still analyses the file.

    Args:
        tmp_path: Project that receives the harmless source fixture.
        monkeypatch: Makes the project the hook's working directory.
        rule_id: Retired or misspelt rule that must suppress nothing.
        message: Diagnostic wording that explains why this ID was rejected.

    Returns:
        None. Checks the warning, a retained finding, and the explicit diagnostics gate.
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / "app.py").write_text(f"# gruff: disable-file={rule_id} -- compatibility test\nvalue = 1\n")
    args = ("--no-config", "app.py")
    result = _invoke_hook(*args)
    payload = json.loads(result.stdout)

    assert result.exit_code == 0, result.output
    (diagnostic,) = payload["diagnostics"]
    assert diagnostic["type"] == "suppression-unknown-rule"
    assert diagnostic["severity"] == "warning"
    assert message in diagnostic["message"]
    assert any(finding["ruleId"] == "docs.missing-module-docstring" for finding in payload["findings"])
    assert _invoke_hook("--fail-on-diagnostics", *args).exit_code == 1


def test_hook_piped_patch_limits_findings_without_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Use only added lines from a patch even when the project has no Git history.

    Args:
        tmp_path: Standalone project with a finding on a context line and another on the added line.
        monkeypatch: Makes the project the hook's working directory.

    Returns:
        None. Checks the selected finding and that an empty patch cannot gate on existing findings.
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / "app.py").write_text('"""Server."""\napp.run(host="0.0.0.0")\nbackup.run(host="0.0.0.0")\n')
    patch = '--- a/app.py\n+++ b/app.py\n@@ -2 +2,2 @@\n app.run(host="0.0.0.0")\n+backup.run(host="0.0.0.0")\n'
    args = ("--no-config", "--diff", "-", "--fail-on", "advisory", "app.py")

    result = _invoke_hook(*args, stdin=patch)
    payload = json.loads(result.stdout)
    assert result.exit_code == 1, result.output
    assert payload["run"]["mode"] == "diff"
    assert [(finding["line"], finding["baselineStatus"]) for finding in payload["findings"]] == [(3, None)]

    clean = _invoke_hook(*args, stdin="")
    assert clean.exit_code == 0, clean.output
    assert json.loads(clean.stdout)["findings"] == []


@pytest.mark.parametrize(
    ("stdin", "diagnostic_type"),
    [("git: not a repository\n", "changed-region"), ("", "baseline")],
    ids=["invalid-patch", "no-comparison-base"],
)
def test_hook_piped_patch_refuses_unverifiable_gates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stdin: str, diagnostic_type: str) -> None:
    """Refuse an unreadable patch or a new-only gate with no comparison base.

    Args:
        tmp_path: Standalone project with a valid Python file.
        monkeypatch: Makes the project the hook's working directory.
        stdin: Invalid diff text or an empty, valid patch.
        diagnostic_type: Existing diagnostic type for the failing input or gate.

    Returns:
        None. Checks that the refusal publishes one fatal diagnostic and no findings.
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / "app.py").write_text('"""Server."""\n')
    result = _invoke_hook("--no-config", "--diff", "-", "--fail-on-new", "app.py", stdin=stdin)
    payload = json.loads(result.stdout)

    assert result.exit_code == 2, result.output
    assert [(entry["type"], entry["severity"]) for entry in payload["diagnostics"]] == [(diagnostic_type, "fatal")]
    assert payload["findings"] == []


@pytest.mark.skipif(_GIT is None, reason="git binary not installed")
def test_hook_diff_fails_closed_when_base_revision_cannot_parse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed with exit 2 when the ``--diff`` base revision has a fatal parse diagnostic.

    Args:
        tmp_path: Temporary git repository whose HEAD commit contains invalid Python syntax.
        monkeypatch: Changes into the temporary repository.

    Returns:
        None. Checks that a syntax-broken base revision emits a fatal diagnostic instead of masquerading as zero base findings.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    _git("config", "user.email", "tests@example.invalid")
    _git("config", "user.name", "Tests")
    src = tmp_path / "src"
    src.mkdir()
    target = src / "app.py"
    target.write_text("def broken(:\n")
    _git("add", "src/app.py")
    _git("commit", "-m", "broken base")
    target.write_text('"""Fixed."""\nVALUE = 1\n')

    result = _invoke_hook("--no-config", "--diff", "HEAD", "--format", "json", "src/app.py")
    payload = json.loads(result.stdout)

    assert result.exit_code == 2, result.output
    assert payload["diagnostics"][0]["type"] == "changed-region"


@pytest.mark.skipif(_GIT is None, reason="git binary not installed")
def test_hook_diff_changed_ranges_spends_base_credit_on_unchanged_occurrence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep a newly inserted earlier finding visible under ``hook --diff --changed-ranges`` when a matching later finding is untouched.

    Args:
        tmp_path: Temporary git repository with one pre-existing finding on line 5 and a newly inserted matching finding on line 3.
        monkeypatch: Changes into the temporary repository.

    Returns:
        None. Checks that the unchanged later finding spends the base credit while the changed line 3 finding survives.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    _git("config", "user.email", "tests@example.invalid")
    _git("config", "user.name", "Tests")
    src = tmp_path / "src"
    src.mkdir()
    target = src / "app.py"
    target.write_text('"""Server."""\nFIRST = 1\nSECOND = 2\nTHIRD = 3\napp.run(host="0.0.0.0")\n')
    _git("add", "src/app.py")
    _git("commit", "-m", "initial")
    target.write_text('"""Server."""\nFIRST = 1\napp.run(host="0.0.0.0")\nTHIRD = 3\napp.run(host="0.0.0.0")\n')

    result = _invoke_hook("--no-config", "--diff", "HEAD", "--changed-ranges", "3-3", "--format", "json", "src/app.py")
    payload = json.loads(result.stdout)

    assert result.exit_code == 0, result.output
    assert [finding["line"] for finding in payload["findings"]] == [3]


def test_hook_reports_config_error_for_unsupported_python_version(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Emit a structured ``config`` diagnostic and exit 2 when ``minimumPythonVersion`` is below 3.11.

    Args:
        tmp_path: Project root holding a config with ``minimumPythonVersion: "3.10"`` and a sample module.
        monkeypatch: Changes into the project so hook discovers its config.

    Returns:
        None. Checks exit code 2, ``config.schemaOk is False``, and the diagnostic type and message.
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".gruff-py.yaml").write_text('schemaVersion: gruff-py.config.v0.1\nminimumPythonVersion: "3.10"\n')
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text('"""Sample."""\nVALUE = 1\n')

    result = _invoke_hook("--format", "json", "src/app.py")
    payload = json.loads(result.output)

    assert result.exit_code == 2, result.output
    assert payload["config"]["schemaOk"] is False
    assert payload["diagnostics"][0]["type"] == "config"
    assert "3.11" in payload["config"]["error"]["message"]


def _generate_baseline(baseline_path: Path) -> None:
    """Write the ratified baseline v3 file the hook applies, the same file a user gets from analyse.

    Args:
        baseline_path: Destination for the generated baseline.

    Returns:
        None. Writes the baseline to baseline_path and checks that the file exists.
    """
    result = CliRunner().invoke(
        main,
        ["analyse", "--no-config", "--no-baseline", "--generate-baseline-path", str(baseline_path), "src"],
    )
    assert baseline_path.exists(), result.output


def _hook(*args: str) -> dict[str, Any]:
    """Run the hook command in JSON format and parse its payload.

    Args:
        args: Hook flags and paths, in order.

    Returns:
        The parsed payload, after asserting that the command exited 0.
    """
    result = _invoke_hook("--format", "json", *args)
    assert result.exit_code == 0, result.output
    return json.loads(result.output)


def _invoke_hook(*args: str, stdin: str | None = None):
    """Invoke the hook command through Click's test runner.

    Args:
        args: Hook flags and paths, in order.
        stdin: Text supplied to a hook that reads a patch.

    Returns:
        The runner's result, whatever the exit code.
    """
    return CliRunner().invoke(main, ["hook", *args], input=stdin)


def _finding_by_rule(payload: dict[str, Any], rule_id: str) -> dict[str, Any]:
    """Pick the single finding a hook payload reports for one rule.

    Args:
        payload: Parsed hook payload whose findings are searched.
        rule_id: Rule whose finding is wanted.

    Returns:
        That finding, after asserting that exactly one matches.
    """
    matches = [finding for finding in payload["findings"] if finding["ruleId"] == rule_id]
    assert len(matches) == 1
    return matches[0]


def _rule_ids(payload: dict[str, Any]) -> set[str]:
    """Collect the rule ids a hook payload reports.

    Args:
        payload: Parsed hook payload whose findings supply the rule ids.

    Returns:
        The distinct rule ids of its findings.
    """
    return {finding["ruleId"] for finding in payload["findings"]}


def test_long_file_helpers_honor_substantive_line_contract(tmp_path: Path) -> None:
    """Both hook fixtures generate exactly the requested substantive assignments.

    Args:
        tmp_path: Temporary directory receiving the two generated Python files.

    Returns:
        None. Parses both generated files and checks their assignment counts.
    """
    plain_file = tmp_path / "plain.py"
    eval_file = tmp_path / "eval.py"

    _write_long_file(plain_file, total_lines=3)
    _write_long_file_with_unverified_request(eval_file, request_line=3, total_lines=3)

    plain_tree = ast.parse(plain_file.read_text())
    eval_tree = ast.parse(eval_file.read_text())
    assert sum(isinstance(statement, ast.Assign) for statement in plain_tree.body) == 3
    assert sum(isinstance(statement, ast.Assign) for statement in eval_tree.body) == 3


def _write_long_file(path: Path, *, total_lines: int) -> None:
    """Write a module made of a docstring line followed by numbered assignments.

    Args:
        path: Module to create or overwrite.
        total_lines: Number of assignment lines after the docstring line.

    Returns:
        None. Writes the module to path. A nonpositive assignment count leaves only the docstring.
    """
    # Substantive assignments, not blank padding: file-length counts substantive lines only.
    lines = ['"""Utilities for hook contract conformance."""\n']
    for line in range(2, total_lines + 2):
        lines.append(f"value_{line} = {line}\n")
    path.write_text("".join(lines))


def _write_long_file_with_unverified_request(path: Path, *, request_line: int, total_lines: int) -> None:
    """Write a module of substantive assignments for the hook tests, with an optional request that disables TLS verification.

    Args:
        path: Module to create or overwrite.
        request_line: Physical line for the request, counting the docstring as line 1. A line outside the assignments produces no request.
        total_lines: Number of assignment lines after the docstring line. A nonpositive count leaves only the docstring.

    Returns:
        None. Writes the generated module to path.
    """
    lines = ['"""Utilities for hook contract conformance."""\n']
    for line in range(2, total_lines + 2):
        if line == request_line:
            lines.append('value = requests.get("https://example.com", verify=False)\n')
        else:
            lines.append(f"value_{line} = {line}\n")
    path.write_text("".join(lines))


def _git(*args: str) -> str:
    """Run Git in the current test repository.

    Args:
        args: Git subcommand and its arguments.

    Returns:
        Standard output, including any trailing newline.

    Raises:
        subprocess.CalledProcessError: Git exits non-zero.
    """
    return subprocess.run([_GIT or "git", *args], check=True, capture_output=True, text=True).stdout


@pytest.mark.parametrize("mode", ["staged", "unstaged", "HEAD", "working-tree"])
def test_nested_hook_diff_limits_live_and_base_scans(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    """Report a changed finding under a nested project while ignoring unrelated broken files in both trees.

    Args:
        tmp_path: Git repository containing the nested project.
        monkeypatch: Runs Git and the hook from the nested working directory.
        mode: Checks staged edits, unstaged edits, or the working tree against HEAD.

    Returns:
        None. Checks that only the changed file is analysed and its new finding fails the hook.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    project = tmp_path / "nested"
    project.mkdir()
    monkeypatch.chdir(project)
    (project / "pyproject.toml").write_text("")
    (project / "unrelated.py").write_text("def broken(:\n")
    target = project / "app.py"
    target.write_text('"""Server."""\n')
    _git("add", ".")
    _git("-c", "user.name=Tests", "-c", "user.email=tests@example.invalid", "commit", "-m", "nested")
    target.write_text(target.read_text() + 'app.run(host="0.0.0.0")\n')
    # Only the staged variant copies the edited file into the index before running the hook.
    if mode == "staged":
        _git("add", "app.py")
    result = _invoke_hook("--no-config", "--diff", mode, "--fail-on", "none", "--fail-on-new")
    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["run"]["analysedFiles"] == 1
    assert any(f["file"] == "app.py" for f in payload["findings"])


@pytest.mark.skipif(_GIT is None or os.name == "nt", reason="needs git and POSIX file links")
@pytest.mark.parametrize("operand", ["link", "link/app.py", "app-link.py"])
@pytest.mark.parametrize("mode", ["HEAD", "staged", "unstaged"])
def test_hook_diff_checks_a_changed_file_reached_through_a_link(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, operand: str) -> None:
    """Git lists the real file, so a path that goes through a link must still find it.

    Args:
        tmp_path: Git repository with one edited file and links to it and its directory.
        monkeypatch: Runs Git and the hook from the repository.
        mode: Commit, index or working-tree comparison.
        operand: Linked directory, a file below it, or a link to the file.

    Returns:
        None. Checks that the new finding fails the hook under the real file name, and that a size comparison reports it too.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    target = tmp_path / "src" / "app.py"
    target.parent.mkdir()
    target.write_text('"""Server."""\n')
    (tmp_path / "link").symlink_to("src")
    (tmp_path / "app-link.py").symlink_to("src/app.py")
    _git("add", ".")
    _git("-c", "user.name=Tests", "-c", "user.email=tests@example.invalid", "commit", "-m", "base")
    target.write_text(target.read_text() + 'app.run(host="0.0.0.0")\n')

    # Only the staged comparison reads the edit from the index.
    if mode == "staged":
        _git("add", "src/app.py")

    result = _invoke_hook("--no-config", "--diff", mode, "--fail-on", "none", "--fail-on-new", operand)

    assert result.exit_code == 1, result.output
    assert {finding["file"] for finding in json.loads(result.stdout)["findings"]} == {"src/app.py"}
    # A size comparison selects its files separately and accepts only a commit or the working tree.
    if mode == "HEAD":
        sized = _invoke_hook("--no-config", "--diff", mode, "--report-size-crossings", operand)
        assert {finding["file"] for finding in json.loads(sized.stdout)["findings"]} == {"src/app.py"}


@pytest.mark.skipif(_GIT is None or not hasattr(os, "mkfifo"), reason="needs git and named pipes")
@pytest.mark.parametrize("name", [".gruff-py.yaml", ".gruff.yaml"])
def test_hook_diff_ignores_a_config_that_is_a_pipe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    """Leave the pipe alone while scanning the base commit too, because reading it waits for a writer that may never come.

    Args:
        tmp_path: Git repository with one edited file, and the folder for the hook's own temporary files.
        monkeypatch: Runs Git from the repository.
        name: Config file name that the pipe takes.

    Returns:
        None. Checks that the hook ends and reports the same findings as without the pipe.
    """
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    _git("init")
    target = project / "app.py"
    target.write_text('"""Server."""\n')
    _git("add", ".")
    _git("-c", "user.name=Tests", "-c", "user.email=tests@example.invalid", "commit", "-m", "base")
    target.write_text(target.read_text() + 'app.run(host="0.0.0.0")\n')
    without_pipe = json.loads(_invoke_hook("--diff", "working-tree", "app.py").stdout)
    os.mkfifo(project / name)

    # A process of its own can be stopped when the read blocks, and it leaves its files in the test's folder.
    result = subprocess.run(
        [sys.executable, "-m", "gruffpy", "hook", "app.py", "--diff", "working-tree"],
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, "TMPDIR": str(tmp_path)},
    )

    assert without_pipe["findings"]
    assert json.loads(result.stdout)["findings"] == without_pipe["findings"], result.stderr


@pytest.mark.skipif(_GIT is None, reason="git is required for hook --diff conformance")
@pytest.mark.parametrize(("deleted_readme", "exit_code"), [("", 0), ("README.md", 1), ("README.rst", 1)])
def test_hook_ref_diff_reports_a_missing_readme_only_when_the_diff_removes_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, deleted_readme: str, exit_code: int
) -> None:
    """Adding a clean file must not report an old project finding as new, while deleting the README must.

    Args:
        tmp_path: Git repository that has a README only when the test deletes it.
        monkeypatch: Runs Git and the hook from the repository.
        deleted_readme: README in the base that the working tree lacks, or an empty string for none.
        exit_code: Expected result of ``--fail-on-new``.

    Returns:
        None. Checks the exit code for the project-level finding.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    (tmp_path / "app.py").write_text('"""Server."""\n')
    if deleted_readme:
        (tmp_path / deleted_readme).write_text("# Server\n")
    _git("add", ".")
    _git("-c", "user.name=Tests", "-c", "user.email=tests@example.invalid", "commit", "-m", "base")
    if deleted_readme:
        (tmp_path / deleted_readme).unlink()
    (tmp_path / "added.py").write_text('"""Client."""\n')

    result = _invoke_hook("--no-config", "--diff", "HEAD", "--fail-on", "none", "--fail-on-new")

    assert result.exit_code == exit_code, result.output


@pytest.mark.skipif(_GIT is None, reason="git is required for hook --diff conformance")
def test_hook_ref_diff_reports_only_the_problem_in_an_added_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Loose pytest settings are an old problem, and a protocol can have implementations outside the diff.

    Args:
        tmp_path: Git repository with loose pytest settings and a protocol that has two implementations.
        monkeypatch: Runs Git and the hook from the repository.

    Returns:
        None. Checks that a new test and a new implementation report only the problem in the new file.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    settings = tmp_path / "pyproject.toml"
    settings.write_text('[project]\nversion = "1"\n[tool.pytest.ini_options]\ntestpaths = ["tests"]\n')
    protocol = tmp_path / "store.py"
    protocol.write_text('"""Stores."""\nfrom typing import Protocol\n\n\nclass Store(Protocol):\n    """Saves rows."""\n')
    (tmp_path / "README.md").write_text("# Stores\n")
    for name in ("disk", "cloud"):
        (tmp_path / f"{name}.py").write_text(f'"""Store."""\nfrom store import Store\n\n\nclass {name.title()}(Store):\n    """Saves rows."""\n')
    _git("add", ".")
    _git("-c", "user.name=Tests", "-c", "user.email=tests@example.invalid", "commit", "-m", "base")
    settings.write_text(settings.read_text().replace('"1"', '"2"'))
    protocol.write_text(protocol.read_text().replace("Saves rows", "Keeps rows"))
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_memory.py").write_text('"""Memory store tests."""\n')
    (tmp_path / "memory.py").write_text(
        '"""Memory store."""\nfrom store import Store\n\napp.run(host="0.0.0.0")\n\n\nclass Memory(Store):\n    """Saves rows."""\n'
    )
    _git("add", ".")

    result = _invoke_hook("--no-config", "--diff", "HEAD", "--fail-on", "none", "--fail-on-new")

    assert result.exit_code == 1, result.output
    assert {finding["file"] for finding in json.loads(result.stdout)["findings"]} == {"memory.py"}


@pytest.mark.skipif(_GIT is None, reason="git is required for hook --diff conformance")
def test_hook_ref_diff_refuses_a_range_that_selects_no_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty range must not look like a clean diff.

    Args:
        tmp_path: Git repository with one commit and an uncommitted finding.
        monkeypatch: Runs Git and the hook from the repository.

    Returns:
        None. Checks that the hook exits 2 instead of passing with no files.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    target = tmp_path / "app.py"
    target.write_text('"""Server."""\n')
    _git("add", ".")
    _git("-c", "user.name=Tests", "-c", "user.email=tests@example.invalid", "commit", "-m", "base")
    target.write_text(target.read_text() + 'app.run(host="0.0.0.0")\n')

    result = _invoke_hook("--no-config", "--diff", "HEAD...HEAD", "--fail-on", "none", "--fail-on-new")

    assert result.exit_code == 2, result.output
    assert [diagnostic["type"] for diagnostic in json.loads(result.stdout)["diagnostics"]] == ["changed-region"]


@pytest.mark.skipif(_GIT is None or os.name == "nt", reason="needs git and a filesystem that allows a colon in a name")
def test_changed_file_named_like_a_drive_does_not_crash_reports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Leave an ignored a:b.py out of a diff report, and exit 2 with a message when the metric command would have to read it.

    Args:
        tmp_path: Git project whose ignored file also changed.
        monkeypatch: Runs both commands inside that project.

    Returns:
        None. The JSON report names only the ordinary changed file.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    (tmp_path / ".gruff-py.yaml").write_text("schemaVersion: gruff-py.config.v0.1\npaths:\n  ignore: ['a:b.py']\n")
    for text in ("X = 1\n", "X = 2\n"):
        for name in ("a:b.py", "ok.py"):
            (tmp_path / name).write_text(text)
        if text == "X = 1\n":
            _git("add", ".")
    report = CliRunner().invoke(main, ["analyse", "--diff", "unstaged", "--format", "json", "--fail-on", "none", "."])
    assert report.exit_code == 0, report.output
    assert json.loads(report.stdout)["diff"]["changedFiles"] == ["ok.py"]

    refused = CliRunner().invoke(main, ["metric-calibration", "--no-config", "."])
    assert refused.exit_code == 2
    assert "drive prefix" in refused.stderr


@pytest.mark.skipif(_GIT is None or os.name == "nt", reason="needs git and a filesystem that allows a backslash in a name")
@pytest.mark.parametrize("mode", ["staged", "unstaged", "HEAD"])
def test_hook_diff_refuses_a_changed_name_with_a_backslash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    """A changed file whose name holds a literal backslash must stop the hook rather than go unchecked.

    Args:
        tmp_path: Git repository holding the oddly named file.
        monkeypatch: Runs Git and the hook from the repository.
        mode: Checks staged edits, unstaged edits, or the working tree against HEAD.

    Returns:
        None. Checks for exit 2 and a diagnostic that explains the name.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    target = tmp_path / "dir\\name.py"
    target.write_text('"""Server."""\n')
    _git("add", ".")
    _git("-c", "user.name=Tests", "-c", "user.email=tests@example.invalid", "commit", "-m", "base")
    target.write_text(target.read_text() + 'app.run(host="0.0.0.0")\n')
    if mode == "staged":
        _git("add", ".")

    result = _invoke_hook("--no-config", "--diff", mode, "--fail-on", "none")

    assert result.exit_code == 2, result.output
    assert "literal backslash" in json.loads(result.stdout)["diagnostics"][0]["message"]


@pytest.mark.skipif(_GIT is None, reason="git is required for hook --diff conformance")
@pytest.mark.parametrize("mode", ["staged", "unstaged"])
def test_hook_replays_pytest_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    """A formatting change in a custom test file keeps its reviewed assertion finding.

    Args:
        tmp_path: Temporary Git project.
        monkeypatch: Runs the hook in the project.
        mode: Compare with HEAD or the index.

    Returns:
        None. Checks both the full finding and its absence from the diff.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    (tmp_path / "pytest.ini").write_text("[pytest]\npython_files = check_*.py\n")
    (tmp_path / ".gruff-py.yaml").write_text("schemaVersion: gruff-py.config.v0.1\nrules:\n  test-quality.no-assertions:\n    enabled: true\n")
    target = tmp_path / "check_one.py"
    target.write_text("def test_one():\n    exercise()\n")
    _git("add", ".")
    _git("-c", "user.name=Tests", "-c", "user.email=tests@example.invalid", "commit", "-m", "base")
    target.write_text("def test_one():  # existing test\n    exercise()\n")
    if mode == "staged":
        _git("add", "check_one.py")
    full = _invoke_hook("--fail-on", "none")
    assert any(row["ruleId"] == "test-quality.no-assertions" for row in json.loads(full.stdout)["findings"])
    result = _invoke_hook("--diff", mode, "--fail-on", "none", "--fail-on-new")
    assert result.exit_code != 2, result.output
    assert all(row["ruleId"] != "test-quality.no-assertions" for row in json.loads(result.stdout)["findings"])


def test_nested_marker_keeps_launch_ignore(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A nested pyproject cannot re-anchor the ignore pattern.

    Args:
        tmp_path: Project with a nested package.
        monkeypatch: Launches the hook at the outer root.

    Returns:
        None. Checks the ignored source never reaches the parser.
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".gruff-py.yaml").write_text("schemaVersion: gruff-py.config.v0.1\npaths:\n  ignore: [nested/ignored.py]\n")
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "pyproject.toml").write_text("")
    (nested / "ignored.py").write_text("def invalid(:\n")
    result = _invoke_hook("nested/ignored.py")
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["run"]["analysedFiles"] == 0
    (nested / ".gruff-py.yaml").write_text("schemaVersion: gruff-py.config.v0.1\npaths:\n  ignore: [other.py]\n")
    (nested / "other.py").write_text("def invalid(:\n")
    (nested / "live.py").write_text("def visible():\n    return 1\n")
    payload = _hook("--fail-on", "none", "--include-ignored", "nested")
    assert "live.py" in {row["file"] for row in payload["findings"]}
    verdict = CliRunner().invoke(main, ["check-ignore", "--format", "json", "nested/ignored.py", "nested/other.py"])
    assert verdict.exit_code == 0, verdict.output
    assert [item["ignored"] for item in json.loads(verdict.stdout)] == [True, True]
    (tmp_path / ".gruff-py.yaml").write_text("schemaVersion: gruff-py.config.v0.1\n")
    assert _hook("nested/other.py")["run"]["analysedFiles"] == 0
    unconfigured = _hook("--no-config", "--fail-on", "none", "nested/live.py")
    assert "live.py" in {row["file"] for row in unconfigured["findings"]}


def test_explicit_launch_config_exclusions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Apply the launch config once and retain the nested project's own exclusions.

    Args:
        tmp_path: Project containing a repeated directory name below a nested project.
        monkeypatch: Runs the CLI from the launch project.

    Returns:
        None. Both scans and the ignore verdict must agree on the live file.
    """
    monkeypatch.chdir(tmp_path)
    outer = tmp_path / ".gruff-py.yaml"
    outer.write_text("schemaVersion: gruff-py.config.v0.1\npaths:\n  ignore: [module/generated/**]\n")
    nested = tmp_path / "module"
    (nested / "generated").mkdir(parents=True)
    (nested / "module/generated").mkdir(parents=True)
    (nested / ".gruff-py.yaml").write_text("schemaVersion: gruff-py.config.v0.1\npaths:\n  ignore: [other.py]\n")
    (nested / "generated/bad.py").write_text("def invalid(:\n")
    (nested / "other.py").write_text("def invalid(:\n")
    (nested / "module/generated/live.py").write_text("def visible():\n    return 1\n")
    for flags in ([], ["--config", outer.name], ["--config", str(outer)], ["--config", f"module/../{outer.name}"]):
        for command in ("analyse", "hook"):
            result = CliRunner().invoke(main, [command, "--format", "json", "--fail-on", "none", *flags, "module"])
            assert result.exit_code == 0, result.output
            assert "module/generated/live.py" in {row["file"] for row in json.loads(result.stdout)["findings"]}
        verdict = CliRunner().invoke(main, ["check-ignore", "--format", "json", *flags, "module/other.py", "module/module/generated/live.py"])
        assert verdict.exit_code == 0, verdict.output
        assert [item["ignored"] for item in json.loads(verdict.stdout)] == [True, False]


def test_plain_addition_preserves_literal_b_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Check the hook selects the same new file with a plain or Git-prefixed path.

    Args:
        tmp_path: Project containing a literal b directory.
        monkeypatch: Runs the hook in that project.

    Returns:
        None. Checks discovery and the changed finding path.
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / "b").mkdir()
    (tmp_path / "b/mod.py").write_text("def visible():\n    return 1\n")
    for header in ("--- /dev/null\n+++ b/mod.py", "diff --git a/b/mod.py b/b/mod.py\n--- /dev/null\n+++ b/b/mod.py"):
        patch = header + "\n@@ -0,0 +1,2 @@\n+def visible():\n+    return 1\n"
        result = _invoke_hook("--diff", "-", "--fail-on", "none", "b/mod.py", stdin=patch)
        assert result.exit_code == 0, result.output
        payload = json.loads(result.stdout)
        assert payload["run"]["analysedFiles"] == 1, header
        assert "b/mod.py" in {row["file"] for row in payload["findings"]}, header


@pytest.mark.skipif(_GIT is None, reason="git is required for hook --diff conformance")
def test_staged_hook_base_scan_keeps_default_ignores(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Skip a staged vendored file in the base scan as the live scan does, so its Python 2 syntax cannot fail the hook.

    Args:
        tmp_path: Git repository holding an application module and a vendored module that does not parse.
        monkeypatch: Runs Git and the hook inside that repository.

    Returns:
        None. Checks that the hook succeeds and analyses only the application module.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    app = tmp_path / "app.py"
    legacy = tmp_path / "vendor" / "legacy.py"
    legacy.parent.mkdir()
    app.write_text('"""App."""\nVALUE = 1\n')
    legacy.write_text('print "old"\n')
    _git("add", ".")
    _git("-c", "user.name=Tests", "-c", "user.email=tests@example.invalid", "commit", "-m", "base")
    app.write_text('"""App."""\n# Reviewed.\nVALUE = 1\n')
    legacy.write_text('# Reviewed.\nprint "old"\n')
    _git("add", ".")
    result = _invoke_hook("--no-config", "--diff", "staged", "--fail-on", "none", "--fail-on-new")
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["run"]["analysedFiles"] == 1


@pytest.mark.skipif(_GIT is None, reason="git is required for hook --diff conformance")
@pytest.mark.parametrize("mode", ["staged", "unstaged"])
def test_hook_replays_only_files_accepted_by_live_discovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    """Keep a reviewed finding in a tracked build directory while skipping a Git-ignored file in both scans.

    Args:
        tmp_path: Repository with a Git ignore file that allows build and excludes legacy source.
        monkeypatch: Runs the hook inside the repository.
        mode: Selects a staged or unstaged comparison.

    Returns:
        None. The hook analyses one file and counts no new findings.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    (tmp_path / ".gitignore").write_text("legacy/\n")
    (tmp_path / "build").mkdir()
    (tmp_path / "legacy").mkdir()
    app = tmp_path / "build" / "app.py"
    legacy = tmp_path / "legacy" / "old.py"
    app.write_text('"""Server."""\napp.run(host="0.0.0.0", port=8000)\n')
    legacy.write_text('print "old"\n')
    _git("add", ".")
    _git("add", "-f", "legacy/old.py")
    _git("-c", "user.name=Tests", "-c", "user.email=tests@example.invalid", "commit", "-m", "base")
    app.write_text(app.read_text().replace("8000", "8001"))
    legacy.write_text('# A legacy edit.\nprint "old"\n')
    if mode == "staged":
        _git("add", "-u")

    result = _invoke_hook("--no-config", "--diff", mode, "--fail-on", "none", "--fail-on-new")

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["run"]["analysedFiles"] == 1


def test_first_staged_hook_uses_empty_base(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Treat a finding in the first staged file as new before the repository has a commit.

    Args:
        tmp_path: Directory for the new Git repository.
        monkeypatch: Runs Git and the hook inside that repository.

    Returns:
        None. Checks that the first staged finding fails the new-finding gate.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    (tmp_path / "app.py").write_text('"""Server."""\napp.run(host="0.0.0.0")\n')
    _git("add", "app.py")
    result = _invoke_hook("--no-config", "--diff", "staged", "--fail-on", "none", "--fail-on-new")
    assert result.exit_code == 1, result.output
    assert json.loads(result.stdout)["findings"]


@pytest.mark.skipif(_GIT is None, reason="git is required for hook --diff conformance")
def test_nested_hook_base_honours_worktree_gitignore(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep an ignored base file with invalid syntax out of a nested package comparison.

    Args:
        tmp_path: Git repository with a tracked file ignored above the package.
        monkeypatch: Launches the hook inside the package.

    Returns:
        None. The hook reports the new finding in app.py without failing on the older local.py.
    """
    monkeypatch.chdir(tmp_path)
    _git("init")
    (tmp_path / ".gitignore").write_text("/pkg/local.py\n")
    package = tmp_path / "pkg"
    package.mkdir()
    (package / "pyproject.toml").touch()
    (package / "local.py").write_text("def broken(:\n")
    (package / "app.py").write_text('"""App."""\nVALUE = 1\n')
    _git("add", "-f", "pkg")
    tree = _git("write-tree").strip()
    (package / "local.py").write_text('"""Local."""\n')
    (package / "app.py").write_text('"""App."""\nVALUE = 1  # ty: ignore\n')
    monkeypatch.chdir(package)

    result = _invoke_hook("--diff", tree, "--fail-on-new", "--fail-on", "none")
    assert result.exit_code == 1, result.output
    assert [(row["file"], row["ruleId"]) for row in json.loads(result.stdout)["findings"]] == [("app.py", "docs.ignore-directive-reason")]


def test_empty_stdin_patch_skips_unrelated_broken_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty patch analyses zero files even if a source in the requested directory cannot parse.

    Args:
        tmp_path: Directory containing the unparseable source file.
        monkeypatch: Runs the hook from that directory.

    Returns:
        None. Checks that the hook succeeds and reports zero analysed files.
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / "unrelated.py").write_text("def broken(:\n")
    result = _invoke_hook("--no-config", "--diff", "-", stdin="")
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["run"]["analysedFiles"] == 0


@pytest.mark.skipif(_GIT is None, reason="git is required to produce a patch")
@pytest.mark.parametrize("command", ["analyse", "hook"])
@pytest.mark.parametrize(
    ("pathspecs", "expected"),
    [((), {"inside.py"}), (("../root.py",), set()), ((".",), {"inside.py"})],
    ids=["mixed", "outside-only", "package-only"],
)
def test_piped_git_patch_selects_only_the_nested_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, pathspecs: tuple[str, ...], expected: set[str]
) -> None:
    """A repository-level change with the same name must not select an unchanged file in the nested package.

    Args:
        tmp_path: Repository containing the package and a same-named file at its root.
        monkeypatch: Switches from the repository root to the package before running Git and Gruff.
        command: CLI entry point that reads the patch, either analyse or hook.
        pathspecs: Paths passed to Git from inside the package. An empty tuple includes every staged file.
        expected: Files with findings, empty when only the repository-level file changed.

    Returns:
        None. Checks that only the changed package file produces a finding.
    """
    package = tmp_path / "package"
    package.mkdir()
    (package / "pyproject.toml").touch()
    monkeypatch.chdir(tmp_path)
    _git("init")
    for file in [tmp_path / "root.py", package / "inside.py", package / "root.py"]:
        file.write_text('app.run(host="0.0.0.0")\n')
    _git("add", "root.py", "package/inside.py")
    monkeypatch.chdir(package)
    patch = _git("-c", "diff.relative=true", "diff", "--cached", "--no-relative", "--src-prefix=a/", "--dst-prefix=b/", "--", *pathspecs)
    assert patch.startswith("diff --git a/")
    result = CliRunner().invoke(main, [command, "--diff", "-", "--format", "json", "--no-config", "--fail-on", "none"], input=patch)
    assert result.exit_code == 0, result.output
    findings = json.loads(result.stdout)["findings"]
    assert {row["file"] for row in findings} == expected


def test_hook_dir_diff_stdin_zero_match_skips_broken_file_and_refuses_malformed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Zero-match ``hook <dir> --diff -`` runs skip unrelated syntax-broken files with exit 0 and zero diagnostics.

    Args:
        tmp_path: Directory containing ``pkg/`` with a clean and syntax-broken file plus ``other/outside.py``.
        monkeypatch: Runs the hook from ``tmp_path``.

    Returns:
        None. Verifies unscoped fatal parse control, empty/deletion/outside zero-match passes, and malformed refusal.
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pkg").mkdir()
    (tmp_path / "other").mkdir()
    (tmp_path / "pkg" / "clean.py").write_text('"""Clean."""\nCLEAN = 1\n')
    (tmp_path / "pkg" / "broken.py").write_text("def broken(:\n    pass\n")
    (tmp_path / "other" / "outside.py").write_text('"""Outside."""\nOUTSIDE = 1\n')

    unscoped = _invoke_hook("--no-config", "--format", "json", "pkg")
    assert unscoped.exit_code == 2
    assert any(diag["type"] == "parse-error" and diag["severity"] == "fatal" for diag in json.loads(unscoped.stdout)["diagnostics"])

    # An unrelated non-portable filename must also stay ignored by zero-match diff runs.
    if os.name != "nt":
        (tmp_path / "pkg" / "bad\\name.py").write_text('"""Non-portable."""\nX = 1\n')

    deletion_patch = (
        "diff --git a/pkg/removed.py b/pkg/removed.py\ndeleted file mode 100644\n--- a/pkg/removed.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-CLEAN = 1\n"
    )
    outside_patch = (
        "diff --git a/other/outside.py b/other/outside.py\n--- a/other/outside.py\n+++ b/other/outside.py\n@@ -2 +2 @@\n-OUTSIDE = 1\n+OUTSIDE = 2\n"
    )
    for patch in ("", deletion_patch, outside_patch):
        result = _invoke_hook("--no-config", "--diff", "-", "--format", "json", "--fail-on-diagnostics", "pkg", stdin=patch)
        assert result.exit_code == 0, result.output
        payload = json.loads(result.stdout)
        assert payload["run"]["analysedFiles"] == 0
        assert payload["findings"] == []
        assert payload["diagnostics"] == []

    malformed = _invoke_hook("--no-config", "--diff", "-", "--format", "json", "pkg", stdin="upstream patch unavailable\n")
    assert malformed.exit_code == 2
    malformed_payload = json.loads(malformed.stdout)
    assert malformed_payload["findings"] == []
    assert len(malformed_payload["diagnostics"]) == 1
    assert malformed_payload["diagnostics"][0]["type"] == "changed-region"
    assert malformed_payload["diagnostics"][0]["severity"] == "fatal"

    # Analyse must also stop before opening either file when it rejects the supplied patch.
    refused = CliRunner().invoke(
        main,
        ["analyse", "--no-config", "--diff", "-", "--format", "json", "pkg"],
        input="diff --git a/pkg/clean.py b/pkg/clean.py\nnew mode 100755\n",
    )
    assert refused.exit_code == 2, refused.output
    report = json.loads(refused.stdout)
    assert [row["type"] for row in report["diagnostics"]] == ["changed-region"]
    assert report["paths"]["analysedFiles"] == 0
    assert report["findings"] == []
