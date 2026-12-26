"""Shared terminal coverage and presentation order for scans."""

from collections import Counter

from gruffpy.analysis.report import AnalysisReport
from gruffpy.finding.finding import Finding

_CAPPED = {
    "docs.missing-class-docstring",
    "docs.missing-function-docstring",
    "docs.missing-module-docstring",
    "docs.missing-param-doc",
    "docs.missing-raises-doc",
    "docs.missing-return-doc",
}
_GROUPS = {
    pillar: group
    for group, pillars in enumerate(
        (
            ("security", "sensitive-data"),
            ("correctness", "test-quality", "mutation"),
            ("dead-code", "design", "complexity", "size", "maintainability"),
            ("modernisation", "naming", "documentation"),
        )
    )
    for pillar in pillars
}


def scan_status(report: AnalysisReport) -> str:
    """Distinguish a finding gate from lost coverage.

    Args:
        report: Completed scan with its actual parse count.

    Returns:
        The status printed immediately after the finding tally.
    """
    failures = [issue for issue in report.diagnostics if issue.invalidates_run is not False]
    if failures:
        if report.files_parsed and all(issue.type == "parse-error" for issue in failures):
            return "partial (grade covers checked files only)"
        return "failed"
    return "complete" if report.files_parsed else "empty selection"


def coverage(report: AnalysisReport) -> list[str]:
    """Describe the coverage and exclusions behind a terminal grade.

    Args:
        report: Scan after baseline matching.

    Returns:
        Status, file counts, active and reviewed counts, and unassessed pillars.
    """
    status = scan_status(report)
    lines = [f"Status: {status}"]
    patch = report.extensions.diff
    if patch and patch["source"] == "stdin" and not patch["changedFiles"] and status == "empty selection":
        lines.append("Empty patch: no files checked.")
    reasons = Counter(detail.source for detail in report.ignored_path_details)
    files = f"Files: {report.files_parsed} checked · {len(report.ignored_paths)} skipped"
    files += "".join(f" · {reason}: {count}" for reason, count in sorted(reasons.items()))
    lines.append(files + " · list: paths.extensions.py.paths.scanned")
    baseline = report.extensions.baseline
    reviewed = baseline.suppressed_findings if baseline else 0
    review = f"Review: {len(report.findings)} active · {reviewed} baselined"
    lines.append(review + (f" (grade excludes {reviewed} baselined findings)" if reviewed else ""))
    if report.score is None or status == "failed":
        lines.append("Unassessed: all categories")
    else:
        missing = [pillar.pillar for pillar in report.score.pillars if pillar.grade is None]
        if missing:
            lines.append("Unassessed: " + ", ".join(missing))
    return lines


def failure_footer(report: AnalysisReport) -> list[str]:
    """Repeat the affected paths at the end of an incomplete report.

    Args:
        report: Run with all diagnostics.

    Returns:
        Invalidating reasons and a retry instruction, or no lines for a valid scan.
    """
    lines = [f"{issue.file_path or issue.path or 'Scan'}: {issue.message}" for issue in report.diagnostics if issue.invalidates_run is not False]
    if lines:
        lines.append("Scan incomplete. Fix the reported errors and rerun the same command.")
    return lines


def _priority(finding: Finding) -> tuple[int, int, int, str, int, str]:
    """Rank security ahead of other errors and all remaining findings.

    Args:
        finding: Active finding to display.

    Returns:
        Stable terminal sort key with path, line and rule tie breakers.

    Raises:
        KeyError: A pillar has no agreed terminal rank.
    """
    group = _GROUPS[finding.pillar.value]
    severity = ("error", "warning", "advisory").index(finding.severity.value)
    priority = 0 if group == 0 else 1 if severity == 0 else 2
    return priority, group, severity, finding.file_path, finding.line or 0, finding.rule_id


def examples(findings: tuple[Finding, ...]) -> tuple[list[Finding], Counter[str]]:
    """Limit terminal examples after ordering without changing the report.

    Args:
        findings: All active findings selected for display.

    Returns:
        Visible rows and omitted counts per rule.
    """
    shown = []
    counts: Counter[str] = Counter()
    omitted: Counter[str] = Counter()
    for finding in sorted(findings, key=_priority):
        rule = finding.rule_id
        counts[rule] += 1
        if rule in _CAPPED and counts[rule] > 10:
            omitted[rule] += 1
        else:
            shown.append(finding)
    return shown, omitted
