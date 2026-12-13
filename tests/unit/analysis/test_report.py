"""Check native finding counts and how a report becomes a machine-readable envelope.

Path tests cover reuse within one envelope and fresh resolution when the next envelope is built.
"""

from dataclasses import replace
from pathlib import Path

import pytest

from gruffpy.analysis import machine_contract
from gruffpy.analysis.machine_contract import project_relative_path
from gruffpy.analysis.report import AnalysisReport, MachineReportContext
from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity


def _finding(
    *,
    rule_id: str,
    severity: Severity = Severity.WARNING,
    confidence: Confidence = Confidence.HIGH,
    line: int = 1,
    column: int | None = None,
) -> Finding:
    """Build a complexity finding in src/x.py with a fixed message.

    Args:
        rule_id: Identifier used to group the finding in rule-count rows.
        severity: Severity considered when a rule-count row selects its worst band. Defaults to warning.
        confidence: Confidence recorded in serialized findings and rule-count rows; high by default.
        line: Start line stored in the fixture, 1 by default; the machine serializer normalizes 0 to 1.
        column: Column, or None for a line-only finding.

    Returns:
        The configured complexity finding for report assertions.
    """
    return Finding(
        rule_id=rule_id,
        message="msg",
        file_path="src/x.py",
        line=line,
        severity=severity,
        pillar=Pillar.COMPLEXITY,
        tier=RuleTier.V01,
        confidence=confidence,
        column=column,
    )


def _report(findings: tuple[Finding, ...]) -> AnalysisReport:
    """Build a one-file text report around the given findings, with no ignored paths, missing paths or diagnostics.

    Args:
        findings: Findings the report carries.

    Returns:
        The report, with exit code 0.
    """
    return AnalysisReport(
        tool_version="0.1.2-test",
        requested_paths=("src",),
        format="text",
        fail_on="none",
        files_discovered=1,
        files_parsed=1,
        ignored_paths=(),
        missing_paths=(),
        diagnostics=(),
        findings=findings,
        exit_code=0,
    )


def test_finding_counts_by_rule_returns_empty_list_when_no_findings():
    """Return an empty rule-count list for a report with no findings.

    Returns:
        None after the assertion passes.
    """
    rows = _report(()).finding_counts_by_rule()

    assert rows == []


_SCANNER_COLUMN = 4


def _location_findings() -> tuple[dict, dict]:
    """Serialise a zero-line fixture through normalization to line 1 and a line-7 fixture with the scanner's column.

    Returns:
        The two serialised findings, line-only first.
    """
    payload = _report(
        (
            _finding(rule_id="line.only", line=0),
            _finding(rule_id="scanner.pinpointed", line=7, column=_SCANNER_COLUMN),
        )
    ).to_dict()
    line_only, pinpointed = payload["findings"]
    return line_only, pinpointed


def test_machine_contract_pins_a_line_only_location() -> None:
    """Serialise a line-only finding created at line 0 as line 1 of its file, with line-only location precision.

    Returns:
        None after the assertions pass.
    """
    line_only, _ = _location_findings()

    assert line_only["file"] == "src/x.py"
    assert line_only["line"] == 1
    assert line_only["metadata"]["locationPrecision"] == "line-only"


def test_machine_contract_omits_the_keys_a_line_only_finding_cannot_fill() -> None:
    """Omit the column, symbol and filePath keys from a serialised line-only finding.

    Returns:
        None after the assertions pass.
    """
    line_only, _ = _location_findings()

    assert "column" not in line_only
    assert "symbol" not in line_only
    assert "filePath" not in line_only


def test_machine_contract_pins_a_scanner_column_location() -> None:
    """Serialise a scanner-pinpointed finding with its column and scanner-pinpointed location precision.

    Returns:
        None after the assertions pass.
    """
    _, pinpointed = _location_findings()

    assert pinpointed["column"] == _SCANNER_COLUMN
    assert pinpointed["metadata"]["locationPrecision"] == "scanner-pinpointed"


def test_finding_counts_by_rule_sorts_by_count_desc_then_rule_id_asc():
    """Sort rule counts from the highest count to the lowest.

    Returns:
        None after the assertion passes.
    """
    findings = (
        _finding(rule_id="b.rule"),
        _finding(rule_id="a.rule"),
        _finding(rule_id="b.rule"),
        _finding(rule_id="c.rule"),
        _finding(rule_id="a.rule"),
        _finding(rule_id="a.rule"),
    )

    rows = _report(findings).finding_counts_by_rule()

    assert [(row["ruleId"], row["count"]) for row in rows] == [
        ("a.rule", 3),
        ("b.rule", 2),
        ("c.rule", 1),
    ]


def test_finding_counts_by_rule_includes_severity_and_confidence_from_findings():
    """Carry each rule's severity and confidence from its findings into the rule-count rows.

    Returns:
        None after the assertions pass.
    """
    findings = (
        _finding(rule_id="naming.x", severity=Severity.ADVISORY, confidence=Confidence.MEDIUM),
        _finding(rule_id="naming.x", severity=Severity.ADVISORY, confidence=Confidence.MEDIUM),
        _finding(rule_id="complexity.y", severity=Severity.WARNING, confidence=Confidence.HIGH),
    )

    rows = _report(findings).finding_counts_by_rule()

    by_id = {row["ruleId"]: row for row in rows}
    assert by_id["naming.x"]["severity"] == "advisory"
    assert by_id["naming.x"]["severityCounts"] == {"error": 0, "warning": 0, "advisory": 2}
    assert by_id["naming.x"]["confidence"] == "medium"
    assert by_id["complexity.y"]["severity"] == "warning"
    assert by_id["complexity.y"]["severityCounts"] == {"error": 0, "warning": 1, "advisory": 0}
    assert by_id["complexity.y"]["confidence"] == "high"


def test_finding_counts_by_rule_reports_worst_severity_when_rule_emits_mixed_bands():
    """Threshold-based rules can emit warning + error in the same run; the grouped
    row must label the bucket by the worst severity so triage isn't misled.

    Returns:
        None after the assertions pass.
    """
    findings = (
        _finding(rule_id="complexity.cyclomatic", severity=Severity.WARNING, line=10),
        _finding(rule_id="complexity.cyclomatic", severity=Severity.ERROR, line=20),
        _finding(rule_id="complexity.cyclomatic", severity=Severity.ERROR, line=30),
    )

    rows = _report(findings).finding_counts_by_rule()

    assert rows[0]["ruleId"] == "complexity.cyclomatic"
    assert rows[0]["count"] == 3
    assert rows[0]["severity"] == "error"
    assert rows[0]["severityCounts"] == {"error": 2, "warning": 1, "advisory": 0}


def test_finding_counts_by_rule_worst_severity_independent_of_finding_order():
    """The first finding's severity must not lock the row; order shouldn't matter.

    Returns:
        None after the assertions pass.
    """
    error_first = _report(
        (
            _finding(rule_id="r", severity=Severity.ERROR, line=1),
            _finding(rule_id="r", severity=Severity.WARNING, line=2),
            _finding(rule_id="r", severity=Severity.ADVISORY, line=3),
        )
    ).finding_counts_by_rule()
    advisory_first = _report(
        (
            _finding(rule_id="r", severity=Severity.ADVISORY, line=1),
            _finding(rule_id="r", severity=Severity.WARNING, line=2),
            _finding(rule_id="r", severity=Severity.ERROR, line=3),
        )
    ).finding_counts_by_rule()

    assert error_first[0]["severity"] == "error"
    assert advisory_first[0]["severity"] == "error"


def test_machine_envelope_resolves_each_finding_path_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve a file's path once while one envelope is built, however many findings that file carries.

    Args:
        monkeypatch: Counts the inputs passed to the path resolver.

    Returns:
        None after the assertions pass.
    """
    resolved: list[str] = []
    original = machine_contract._resolve_project_relative_path

    def counting_resolver(value: str, root: str, resolved_roots: dict[str, Path]) -> str | None:
        """Record the input, then resolve it as the serializer would.

        Args:
            value: Path the serializer asked about.
            root: Project root it is made relative to.
            resolved_roots: Roots already resolved in this envelope.

        Returns:
            The real resolver's result.
        """
        resolved.append(value)
        return original(value, root, resolved_roots)

    monkeypatch.setattr(machine_contract, "_resolve_project_relative_path", counting_resolver)

    payload = _report(tuple(_finding(rule_id=f"rule.{line}", line=line) for line in (1, 2, 3))).to_dict()

    assert [finding["file"] for finding in payload["findings"]] == ["src/x.py"] * 3
    assert resolved.count("src/x.py") == 1


def test_project_relative_path_follows_a_moved_link_on_the_next_call(tmp_path: Path) -> None:
    """Resolve a finding's link again in the next envelope so an out-of-project target cannot be published.

    Args:
        tmp_path: Holds the project, one file inside it and one file outside it.

    Returns:
        None after the assertions pass.
    """
    project = tmp_path / "project"
    project.mkdir()
    (project / "real.py").write_text("", encoding="utf-8")
    outside = tmp_path / "outside.py"
    outside.write_text("", encoding="utf-8")
    link = project / "link.py"
    link.symlink_to(project / "real.py")
    finding = replace(_finding(rule_id="rule.x"), file_path="link.py")
    report = replace(_report((finding,)), machine_context=MachineReportContext(project_root=str(project)))
    assert report.to_dict()["findings"][0]["file"] == "real.py"
    assert project_relative_path("link.py", str(project)) == "real.py"

    link.unlink()
    link.symlink_to(outside)

    assert project_relative_path("link.py", str(project)) is None
    with pytest.raises(ValueError, match="link.py"):
        report.to_dict()
