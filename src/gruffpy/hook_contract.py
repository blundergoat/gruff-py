"""Translate analysis results into `gruff.hook.v2` for coding-agent hooks.

The hook uses the normal analyser so agent results come from the same rule engine as a terminal scan.
This module applies the requested attribution and packages findings, diagnostics and suppressions for the agent.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gruffpy.analysis.analysis_run_request import AnalysisRunRequest
from gruffpy.analysis.baseline import BaselineApplyResult, BaselineOptions, reviews_of
from gruffpy.analysis.changed_region import ChangedRegionSet, conflicted_files, working_tree_changes
from gruffpy.analysis.machine_contract import diagnostic_file_path, project_relative_path
from gruffpy.analysis.report import AnalysisReport
from gruffpy.analysis.run_diagnostic import RunDiagnostic
from gruffpy.analysis.runner import review_diagnostics, run_analysis
from gruffpy.analysis.suppression_summary import SuppressionSummary
from gruffpy.command.check_ignore_verdict import launch_exclusions
from gruffpy.command.init_config import existing_config_source
from gruffpy.config.exceptions import ConfigError
from gruffpy.finding.baseline_identity import finding_identities
from gruffpy.finding.fail_threshold import FailThreshold
from gruffpy.finding.finding import Finding
from gruffpy.finding.output_format import OutputFormat
from gruffpy.finding.severity import Severity
from gruffpy.reporting.finding_display_filter import FindingDisplayFilter
from gruffpy.rule.catalog import documentation_for_rule
from gruffpy.version import TOOL_NAME, VERSION

HOOK_CONTRACT_VERSION = "gruff.hook.v2"

_ASCII_DIGITS = re.compile(r"[0-9]+")

_CONFIG_ERROR_REMEDIATION = "Fix the reported problem in the project configuration, or pass --no-config to run without it."

_SEVERITY_SORT_RANK = {
    Severity.ERROR: 0,
    Severity.WARNING: 1,
    Severity.ADVISORY: 2,
}

_FILE_SCOPE_RULE_IDS = frozenset(
    {
        "docs.missing-module-docstring",
        "docs.todo-density",
        "naming.test-naming-consistency",
        "size.file-length",
        "test-quality.naming-consistency",
    }
)

_LINE_UNITS_BY_METADATA_KEY = (
    "lines",
    "averageLines",
)

_COUNT_UNITS_BY_METADATA_KEY = (
    "assertions",
    "attributes",
    "cycles",
    "fieldCount",
    "groupSize",
    "markers",
    "methodCount",
    "mocks",
    "parameters",
    "publicMethods",
)

_MEASURED_METADATA_KEYS = (*_LINE_UNITS_BY_METADATA_KEY, *_COUNT_UNITS_BY_METADATA_KEY)


@dataclass(frozen=True, slots=True)
class _HookFilterResult:
    """Carry the findings and suppression count for a hook response.

    The agent sees the retained findings as review prompts.
    The count explains how many findings were removed by the changed-region filter.
    """

    findings: tuple[Finding, ...]
    suppressed_count: int


def capabilities_payload() -> dict[str, Any]:
    """Return the advertised hook contract capability payload.

    Returns:
        JSON-serializable capabilities for gruff-py hook --capabilities, including the contract version and supported hook features,
        flag names and the flag-order declaration.
    """
    return {
        "contractVersion": HOOK_CONTRACT_VERSION,
        "analyzer": {"name": TOOL_NAME, "version": VERSION},
        "supports": {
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
        },
        "flags": {
            "baseline": "--baseline",
            "changedRanges": "--changed-ranges",
            "deepScanBudget": "--deep-scan-budget",
            "diff": "--diff",
            "failOnDiagnostics": "--fail-on-diagnostics",
            "minConfidence": "--min-confidence",
            "sizeBandCrossings": "--report-size-crossings",
        },
        "flagOrder": "any",
    }


def config_error_payload(exc: ConfigError) -> dict[str, Any]:
    """Return a hook payload for configuration failures.

    Args:
        exc: Config loading or schema validation failure raised before analysis
            can run.

    Returns:
        JSON-serializable hook payload with no findings, schemaOk set to false, and a configuration error object with remediation.
    """
    payload = fatal_payload("config", str(exc))
    payload["config"] = {
        "schemaOk": False,
        "error": {"message": str(exc), "remediation": _CONFIG_ERROR_REMEDIATION},
    }
    return payload


def fatal_payload(diagnostic_type: str, message: str) -> dict[str, Any]:
    """Build a fatal hook payload when a failure prevents a successful hook result.

    Required fields retain their normal shape, with no findings or analysed files.
    The fatal diagnostic carries the reason so consumers do not need to scrape stderr.

    Args:
        diagnostic_type: Stable machine-readable kind, such as `config`,
            `baseline`, or `changed-region`.
        message: Error detail published as the fatal diagnostic message.

    Returns:
        JSON-serializable hook payload carrying one fatal diagnostic.
    """
    return {
        "contractVersion": HOOK_CONTRACT_VERSION,
        "analyzer": {"name": TOOL_NAME, "version": VERSION},
        "run": _run_payload(mode="full", scope="file", paths=(), analysed_files=0, baseline_path=None, baseline_schema=None, project_root="."),
        "findings": [],
        "suppressed": {"count": 0},
        "suppressions": [],
        "ignored": {"paths": []},
        "diagnostics": [
            {
                "type": diagnostic_type,
                "severity": "fatal",
                "message": message,
                "file": None,
                "line": None,
                "path": None,
            }
        ],
        "config": {"schemaOk": True, "error": None},
    }


def _run_payload(
    *,
    mode: str,
    scope: str,
    paths: tuple[str, ...],
    analysed_files: int,
    baseline_path: str | None,
    baseline_schema: str | None,
    project_root: str,
) -> dict[str, Any]:
    """Describe the scope and comparison used to reach a hook verdict.
    The agent can distinguish a scan with zero analysed files from a completed scan that returned no findings.

    Args:
        mode: Which region selector chose the work: changed-ranges, diff, since, or full.
        scope: How wide each changed line was taken to be: symbol, hunk, or file.
        paths: The operands as the caller gave them.
        analysed_files: How many files were actually analysed; zero is reported, never hidden.
        baseline_path: Baseline that classified the run, or None when no baseline was applied.
        baseline_schema: Format of that baseline; ignored when no baseline was applied.
        project_root: Root used to publish an applied baseline's location when it lies within the project.

    Returns:
        The `run` block. A missing baseline leaves its schema and path null. An applied external baseline is recorded without its host path.
    """
    return {
        "mode": mode,
        "scope": scope,
        "paths": list(paths),
        "analysedFiles": analysed_files,
        "baseline": {
            "applied": baseline_path is not None,
            "schemaVersion": baseline_schema if baseline_path is not None else None,
            "path": project_relative_path(baseline_path, project_root) if baseline_path is not None else None,
        },
    }


def hook_payload(
    report: AnalysisReport,
    *,
    paths: tuple[str, ...],
    changed_regions: ChangedRegionSet | None = None,
    base_stable_identities: Counter[str] | None = None,
    base_sizes: dict[tuple[str, int], Finding | None] | None = None,
    mode: str = "full",
    baseline_path: str | None = None,
    applied_baseline: BaselineApplyResult | None = None,
    suppressions: tuple[SuppressionSummary, ...] = (),
) -> dict[str, Any]:
    """Translate a completed analysis into the agent's `gruff.hook.v2` response.
    The hook applies changed-region attribution and reports what it kept, what it suppressed and whether the scan was usable.

    Args:
        report: Native analysis report produced by the normal analyser runner
            before the v3 machine adapter projects it.
        paths: Requested hook path arguments for the run summary.
        changed_regions: Explicit ranges or the Git or stdin patch scope, shared with baseline matching.
        base_sizes: Prior function lengths by declaration identity and namesake count, only for a requested crossing comparison.
        base_stable_identities: Git base occurrence counts. None disables identity filtering.
            An empty counter still establishes a prior base for attributing file and project findings to the edit.
        mode: Which region selector chose the work, for the run audit block.
        baseline_path: Path to the applied baseline as supplied by the caller. None means no baseline was applied.
        applied_baseline: What that baseline made of the findings. None or a finding without a status publishes a null baselineStatus.
        suppressions: Configured, built-in, inline and duplicate audit rows for the hook; include zero-match configured exclusions.

    Returns:
        JSON-serializable hook payload with findings, diagnostics, run details, suppression audit rows, ignored paths and config status.
        The suppressed count covers changed-region removals. Findings removed only by the new-only filter do not contribute.
    """
    filtered = _filter_findings_for_hook(
        report.findings,
        changed_regions=changed_regions,
        base_stable_identities=base_stable_identities,
        base_sizes=base_sizes,
        size_namesakes=report.machine_context.size_namesakes,
        # An applied baseline is a prior base too: it is what lets a whole-file finding be attributed to this edit.
        has_prior_base=base_stable_identities is not None or baseline_path is not None,
    )
    findings = sorted(
        filtered.findings,
        key=lambda finding: (
            _SEVERITY_SORT_RANK[finding.severity],
            finding.file_path,
            finding.line if finding.line is not None else 0,
            finding.rule_id,
        ),
    )
    identities = finding_identities(findings)
    statuses = applied_baseline.statuses if applied_baseline else {}
    # A notice about a finding the hook does not publish would block an unrelated edit under --fail-on-diagnostics.
    uncertain = applied_baseline.uncertain if applied_baseline else ()
    notice = review_diagnostics(reviews_of(uncertain, findings, identities), is_anything_visible=True)
    return {
        "contractVersion": HOOK_CONTRACT_VERSION,
        "analyzer": {"name": TOOL_NAME, "version": report.tool_version},
        "run": _run_payload(
            mode=mode,
            scope="file" if mode == "full" else "symbol",
            paths=paths,
            analysed_files=report.files_parsed,
            baseline_path=baseline_path,
            baseline_schema=applied_baseline.schema_version if applied_baseline else None,
            project_root=report.machine_context.project_root,
        ),
        "findings": [_finding_payload(finding, identities[index], statuses.get(id(finding))) for index, finding in enumerate(findings)],
        "suppressed": {"count": filtered.suppressed_count},
        "suppressions": [_suppression_payload(summary) for summary in suppressions],
        "ignored": {"paths": [detail.to_dict() for detail in report.ignored_path_details]},
        "diagnostics": [_diagnostic_payload(diagnostic, report.machine_context.project_root) for diagnostic in (*report.diagnostics, *notice)],
        "config": {"schemaOk": True, "error": None},
    }


def _suppression_payload(summary: SuppressionSummary) -> dict[str, Any]:
    """Serialize a suppression audit row for the hook payload.

    Args:
        summary: Suppression audit entry, including its count, optional symbol and optional source.

    Returns:
        Hook audit fields using the first path or an empty path, omitting source only when it is None.
    """
    return {
        "rule": summary.rule,
        # Section 13a gives each entry exactly one path; the native audit carries it in the family's list shape.
        "path": summary.paths[0] if summary.paths else "",
        "symbol": summary.symbol,
        "reason": summary.reason,
        "suppressed": summary.suppressed,
        # Configured exclusions omit source; built-in, inline and duplicate suppressions retain their source label.
        **({} if summary.source is None else {"source": summary.source}),
    }


def _diagnostic_payload(diagnostic: RunDiagnostic, project_root: str) -> dict[str, Any]:
    """Publish a run diagnostic with the location and severity the agent needs to interpret it.
    A budget note is a warning and a run-invalidating diagnostic is fatal.

    Args:
        diagnostic: One diagnostic the run produced.
        project_root: Root used to project diagnostic paths.

    Returns:
        The diagnostic with project-relative locations and warning severity when invalidates_run is False, or fatal severity otherwise.
    """
    payload: dict[str, Any] = dict(diagnostic.to_dict())
    payload["file"] = diagnostic_file_path(diagnostic, project_root)
    # Pre-scan failures may have no operand path. Keep a link only when an input was recorded inside the project.
    if diagnostic.path is not None:
        payload["path"] = project_relative_path(diagnostic.path, project_root)
    payload["severity"] = "warning" if diagnostic.invalidates_run is False else "fatal"
    return payload


def _filter_findings_for_hook(
    findings: tuple[Finding, ...],
    *,
    changed_regions: ChangedRegionSet | None = None,
    base_stable_identities: Counter[str] | None = None,
    base_sizes: dict[tuple[str, int], Finding | None] | None = None,
    size_namesakes: Mapping[str, int] | None = None,
    has_prior_base: bool = False,
) -> _HookFilterResult:
    """Apply hook changed-region and new-only semantics to full-scan findings.

    Args:
        findings: Full-scan findings in the order retained by this filter.
        changed_regions: Explicit ranges or the Git or stdin patch scope, shared with baseline matching.
            With base_sizes it only shows which size crossings belong to the edit.
        base_stable_identities: Prior occurrence counts. None disables identity-based filtering.
        base_sizes: Prior sizes by declaration. None disables crossing checks and an empty dict means there are no sizes to compare.
        size_namesakes: How many functions now share each oversized function's name, by baseline identity. None compares no sizes.
        has_prior_base: Whether a Git comparison or applied baseline can attribute file and project findings to the edit.

    Returns:
        Retained findings in input order and the count removed by changed-region rules, excluding new-only removals alone.
    """
    changed = changed_regions or ChangedRegionSet(source="")
    kept: list[Finding] = []
    suppressed_count = 0
    scopes = [_scope_for_finding(finding) for finding in findings]
    crossing_ids: set[int] = set()
    if base_sizes is not None:
        crossing_ids = {
            id(row)
            for key, row in _function_sizes(findings, size_namesakes or {}).items()
            if row is not None and _crosses_size_band(base_sizes.get(key), row) and _is_finding_intersecting_changed_region(row, changed)
        }
        # An edit can cause a new finding on a line it did not touch. Ordinary findings must match the same request without the option.
        changed = ChangedRegionSet(source="")
    covered = {
        index
        for index in _base_covered_findings(findings, scopes, base_stable_identities, changed)
        # Restore only the matching occurrence.
        if id(findings[index]) not in crossing_ids
    }

    for index, finding in enumerate(findings):
        scope = scopes[index]

        if changed.active:
            if scope in {"file", "project"}:
                # Line ranges alone cannot attribute file or project findings to this edit, so both need a prior base.
                # They are also dropped when a Git base occurrence covers them or their file is not among the changed files.
                # A file that a piped patch adds or renames had no whole-file finding under that name before, so it needs no base.
                is_attributable = has_prior_base or (scope == "file" and finding.file_path in changed.introduced_files)
                if not is_attributable or index in covered or not changed.is_file_changed(finding.file_path):
                    suppressed_count += 1
                    continue
            elif not _is_finding_intersecting_changed_region(finding, changed):
                suppressed_count += 1
                continue

        if index in covered:
            continue

        kept.append(finding)

    return _HookFilterResult(findings=tuple(kept), suppressed_count=suppressed_count)


def _base_covered_findings(
    findings: tuple[Finding, ...],
    scopes: list[str],
    base_counts: Counter[str] | None,
    changed: ChangedRegionSet | None = None,
) -> set[int]:
    """Pick the current findings the base already held, spending each key's base count on unchanged locations first.

    One base occurrence covers one current occurrence; added duplicates beyond that count remain eligible before region filtering.

    Args:
        findings: Every current finding, before any region filtering.
        scopes: Each finding's hook scope, aligned by index.
        base_counts: Occurrences of each hook stable identity in the base; None when no base was compared.
        changed: Optional active changed-region set so untouched occurrences spend base credit before edited occurrences.

    Returns:
        Indexes of the findings the base covers; empty without a base.
    """
    if base_counts is None:
        return set()
    remaining = Counter(base_counts)
    covered: set[int] = set()
    changed_active = changed is not None and changed.active

    def spend_key(position: int) -> tuple[int, int, int, int]:
        """Rank occurrences outside changed lines ahead of changed occurrences, then lowest line first.

        Args:
            position: Index into findings for the candidate occurrence.

        Returns:
            Sort key ``(changed_rank, line, column, position)``.
        """
        finding = findings[position]
        in_changed = 1 if (changed_active and changed is not None and _is_finding_intersecting_changed_region(finding, changed)) else 0
        return (in_changed, finding.line or 0, finding.column or 0, position)

    # Spend unchanged locations first (when changed ranges are active), then lowest line first.
    for index in sorted(range(len(findings)), key=spend_key):
        identity = _hook_stable_identity(findings[index], scopes[index])
        if remaining[identity] > 0:
            remaining[identity] -= 1
            covered.add(index)
    return covered


def _scope_for_finding(finding: Finding) -> str:
    """Classify a finding into the hook contract's closed scope enum.

    Args:
        finding: Finding whose start line, rule ID and optional symbol determine its scope.

    Returns:
        Project scope without a start line; otherwise file scope for designated rules, symbol scope for a non-None symbol, or line scope.
    """
    if finding.line is None:
        return "project"
    if finding.rule_id in _FILE_SCOPE_RULE_IDS:
        return "file"
    if finding.symbol is not None:
        return "symbol"
    return "line"


def _hook_stable_identity(finding: Finding, scope: str | None = None) -> str:
    """Build the hook comparison key without source-line positions.

    Args:
        finding: Finding supplying the rule and file. A non-None symbol takes precedence over the scope and message.
        scope: Scope used for a finding without a symbol. None or empty text infers that scope from the finding.

    Returns:
        A 16-character hash of the rule and file plus the symbol, file/project scope, or line-scoped message.
    """
    resolved_scope = scope or _scope_for_finding(finding)
    if finding.symbol is not None:
        payload: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "file": finding.file_path,
            "symbol": finding.symbol,
        }
    elif resolved_scope in {"file", "project"}:
        payload = {
            "ruleId": finding.rule_id,
            "file": finding.file_path,
            "scope": resolved_scope,
        }
    else:
        payload = {
            "ruleId": finding.rule_id,
            "file": finding.file_path,
            "message": finding.message,
        }
    return _stable_hash(payload)


def _function_sizes(findings: tuple[Finding, ...], namesakes: Mapping[str, int]) -> dict[tuple[str, int], Finding | None]:
    """Index function lengths before the hook hides existing findings.

    An identity gives a function's place among those with its name, which means the same thing in two versions only when both hold as many.
    Keeping the count in the key means a function added or removed under that name leaves nothing to compare.

    Args:
        findings: Complete findings before filtering.
        namesakes: How many functions share each oversized function's name, by baseline identity.

    Returns:
        One size finding per declaration identity and namesake count. A repeated key maps to None so the hook cannot pair duplicates by guesswork.
        A function whose namesakes could not be counted is left out.
    """
    sizes: dict[tuple[str, int], Finding | None] = {}
    for row, identity in zip(findings, finding_identities(findings), strict=True):
        if row.rule_id == "size.function-length" and row.symbol and identity is not None and namesakes.get(identity.identity):
            key = (identity.identity, namesakes[identity.identity])
            sizes[key] = None if key in sizes else row
    return sizes


def _crosses_size_band(before: Finding | None, after: Finding) -> bool:
    """Return whether one matched function grew into the upper band at the same line limit.

    Args:
        before: Prior measurement, or None when the declaration has no unique match in the base.
        after: Current measurement.

    Returns:
        True only for a measured increase from the lower band to the upper band with an unchanged threshold.
    """
    if before is None:
        return False
    prior, current = before.metadata, after.metadata
    return (
        prior.get("limitBand") == "lower"
        and current.get("limitBand") == "upper"
        and prior.get("threshold") == current.get("threshold")
        and isinstance(prior.get("lines"), int)
        and isinstance(current.get("lines"), int)
        and current["lines"] > prior["lines"]
    )


def size_comparison_scope(project_root: Path, mode: str) -> tuple[str, ChangedRegionSet]:
    """Resolve the base once so file selection and prior function lengths use the same commit.

    Discovery applies the requested paths afterwards, as it does for ``changed_files_since_ref``.

    Args:
        project_root: Directory for Git operations.
        mode: The working-tree selector compares against HEAD. An explicit ref selects its commit directly.

    Returns:
        The verified commit ID and the changes to scan, including whole-file coverage for non-ignored untracked files.

    Raises:
        ValueError: If Git cannot resolve a unique commit or read the changes.
    """
    ref = "HEAD" if mode == "working-tree" else mode
    # A branch and tag can share a name. Force Git to warn even if the user disabled ambiguity warnings, so the hook can reject the ref.
    verify = ["-c", "core.warnAmbiguousRefs=true", "rev-parse", "--verify", "--end-of-options", ref + "^{commit}"]
    commit = _git_bytes(project_root, verify, reject_warnings=True).decode("ascii").strip()
    return commit, working_tree_changes(project_root, commit, mode, ())


def changed_files_since_ref(project_root: Path, diff_ref: str) -> frozenset[str]:
    """List the files that ``hook --diff <ref>`` or ``--diff working-tree`` may scan.

    Discovery applies the requested paths afterwards. Passing them to Git would lose a changed file reached through a symlink.

    Args:
        project_root: Directory for Git operations.
        diff_ref: The working-tree selector compares against HEAD. Any other value names the base itself.

    Returns:
        Project-relative names that differ from the base, with forward slashes. Includes deletions and non-ignored untracked files.

    Raises:
        ValueError: If the ref does not name one tree or Git cannot list the changes.
    """
    ref = "HEAD" if diff_ref == "working-tree" else diff_ref
    # An empty range such as HEAD...HEAD also gives an empty diff. The base scan refuses ranges, but it does not run when no file changed.
    _git_bytes(project_root, ["ls-tree", "--name-only", ref, "--"])
    tracked = _git_paths(project_root, ["diff", "--relative", "--name-only", "--no-renames", "-z", ref, "--"])
    untracked = _git_paths(project_root, ["ls-files", "--others", "--exclude-standard", "-z", "--"])
    return frozenset(path.replace("\\", "/") for path in (*tracked, *untracked))


def stable_identities_from_git_base(
    *,
    project_root: Path,
    paths: tuple[str, ...],
    diff_ref: str,
    config_path: Path | None,
    no_config: bool,
    include_ignored: bool,
    deep_scan_budget: str = "",
    execution_exclude_rules: tuple[str, ...] = (),
    source_file_scope: frozenset[str] | None = None,
    base_sizes: dict[tuple[str, int], Finding | None] | None = None,
) -> Counter[str]:
    """Count comparable findings before the edit so the hook can identify new ones.

    Replay the earlier source with the live scan's rules and budget.

    Args:
        project_root: Root of the selected project in the working tree, which can differ from the launch directory.
        paths: Scan operands when source_file_scope is None. An empty tuple selects the whole base tree.
        diff_ref: Git selector or the commit pinned for a size comparison. Working-tree and staged use HEAD, unstaged uses the index.
        config_path: Explicit config file. None looks for working-tree config first and leaves discovery to the base scan if none is found.
            The no_config flag disables config loading.
        no_config: Whether config discovery is disabled.
        include_ignored: Whether default-ignored and gitignored paths are
            included in the base analysis.
        deep_scan_budget: Override text shared with working-tree analysis; empty applies no override to the base scan.
        execution_exclude_rules: The same invocation rule exclusions used for the working tree.
        source_file_scope: Project-relative files accepted by live discovery. None discovers files from paths in the base.
            An empty set skips the base scan because no files were accepted.
        base_sizes: Optional output map of prior size findings by declaration identity and namesake count. A duplicate key maps to None.

    Returns:
        Counts by hook stable identity. The counter is empty for staged files before the first commit or when there are no prior findings.

    Raises:
        ValueError: When a requested path sits outside the project root, base-tree materialisation fails,
            or the base analysis exits with a fatal diagnostic.
    """
    base_ref = "HEAD" if diff_ref in {"working-tree", "staged"} else diff_ref
    # Unstaged edits compare with the index: an empty ref makes the base listing and blob reads use staged content.
    if diff_ref == "unstaged":
        base_ref = ""
    # Before the first commit there is no HEAD. Every finding in the staged files is new.
    if diff_ref == "staged" and not _git_bytes(project_root, ["rev-parse", "--revs-only", "HEAD"]).strip():
        return Counter()
    if source_file_scope is not None and not source_file_scope:
        return Counter()
    replay_targets = _project_relative_git_paths(project_root, paths) if source_file_scope is None else tuple(sorted(source_file_scope))
    # Include collection settings in the comparison tree without adding them to the scan operands.
    context_files = ("pytest.ini", "pyproject.toml", "tox.ini", "setup.cfg")
    with tempfile.TemporaryDirectory(prefix="gruff-hook-base-") as tmp:
        base_root = Path(tmp)
        materialized_paths = _materialize_git_base(
            project_root, base_root, base_ref, replay_targets + context_files, exact_files=source_file_scope is not None
        )
        # A scope containing only newly added files has no prior findings.
        if not materialized_paths:
            return Counter()
        if source_file_scope is None:
            base_paths = tuple(path for path in replay_targets if (base_root / path).exists())
        else:
            # Use explicit files because the temporary tree lacks the live .gitignore context that already selected them.
            base_paths = tuple(path for path in materialized_paths if path in source_file_scope)
        # Empty scan operands would select the whole temporary tree.
        if not base_paths:
            return Counter()
        base_config_path = config_path
        # Prefer the working-tree config when no explicit file was supplied so the comparison uses the same rules.
        if not no_config and base_config_path is None:
            found = existing_config_source(project_root)
            base_config_path = found if found is not None and found.is_file() else None
        report = run_analysis(
            AnalysisRunRequest(
                paths=base_paths,
                config_path=base_config_path,
                no_config=no_config,
                output=OutputFormat.JSON,
                fail_threshold=FailThreshold.NONE,
                include_ignored=include_ignored,
                project_root=base_root,
                gitignore_project_root=project_root,
                launch_exclusions=launch_exclusions(project_root, config_path, no_config),
                display_filter=FindingDisplayFilter(),
                baseline=BaselineOptions(disabled=True),
                deep_scan_budget=deep_scan_budget,
                execution_exclude_rules=execution_exclude_rules,
                source_file_scope=source_file_scope,
            )
        )
        fatal = next(
            (
                diagnostic
                for diagnostic in report.diagnostics
                if diagnostic.invalidates_run is not False or (base_sizes is not None and diagnostic.type == "bounded-deep-scan")
            ),
            None,
        )
        # A failed base scan must not masquerade as clean history and flag every unchanged finding as new.
        if fatal is not None or report.exit_code == 2:
            detail = fatal.message if fatal is not None else "base analysis failed"
            base_label = repr(base_ref) if base_ref else "the index"
            raise ValueError(f"Base revision {base_label} analysis failed: {detail}")
        # Use findings before the display floor so visibility settings do not make an unchanged issue look new.
        findings = report.machine_context.summary_findings
        rows = report.findings if findings is None else findings
        if base_sizes is not None:
            base_sizes.update(_function_sizes(rows, report.machine_context.size_namesakes))
        return Counter(_hook_stable_identity(finding, _scope_for_finding(finding)) for finding in rows)


def _project_relative_git_paths(project_root: Path, paths: tuple[str, ...]) -> tuple[str, ...]:
    """Rewrite hook path operands as project-relative POSIX pathspecs for base-tree materialisation and analysis.

    Args:
        project_root: Live repository root the operands are validated against.
        paths: Caller-supplied path operands; empty selects the whole root (``"."``).

    Returns:
        Deduplicated project-relative POSIX pathspecs usable both by ``git ls-tree`` and by analysis under the temporary base checkout.

    Raises:
        ValueError: When an operand resolves outside ``project_root``.
    """
    # A hook run without path operands checks the whole project.
    if not paths:
        return (".",)
    resolved_root = project_root.resolve()
    relative_paths: list[str] = []
    # Rewrite each operand relative to the project, so the same pathspec works in the temporary base checkout.
    for raw_path in paths:
        # An empty operand or "." means the whole project.
        if raw_path in {"", "."}:
            relative_paths.append(".")
            continue
        candidate = Path(raw_path)
        resolved = candidate.resolve() if candidate.is_absolute() else (resolved_root / candidate).resolve()
        # An operand such as ../other/app.py cannot be replayed inside this repository's base revision.
        if not resolved.is_relative_to(resolved_root):
            raise ValueError(f"Input path resolves outside the project root: {raw_path}")
        relative = resolved.relative_to(resolved_root).as_posix()
        relative_paths.append("." if relative == "." else relative)
    return tuple(dict.fromkeys(relative_paths))


def render_json(payload: dict[str, Any]) -> str:
    """Render a hook payload with the same indentation as JSON reports.

    Args:
        payload: JSON-serializable hook payload.

    Returns:
        Pretty-printed JSON terminated with a newline.
    """
    return json.dumps(payload, indent=4) + "\n"


def _finding_payload(finding: Finding, identity: Any = None, baseline_status: str | None = None) -> dict[str, Any]:
    """Build a hook finding entry with location, scope, identities, remediation and metadata.

    Args:
        finding: The finding to reshape.
        identity: Baseline identity supplying stableIdentity and symbolOrdinal; None publishes a null identity and ordinal 0.
        baseline_status: Baseline classification to publish. None emits a null baselineStatus when no classification was supplied.

    Returns:
        JSON-serializable hook finding entry.
    """
    scope = _scope_for_finding(finding)
    return {
        "ruleId": finding.rule_id,
        "pillar": finding.pillar.value,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "scope": scope,
        "file": finding.file_path,
        "line": finding.line,
        "endLine": _end_line_for(finding),
        "symbol": finding.symbol,
        "symbolOrdinal": _symbol_ordinal_from(identity),
        "message": finding.message,
        "remediation": _remediation_for(finding),
        "baselineStatus": baseline_status,
        "metadata": _metadata_for(finding),
        "stableIdentity": identity.identity if identity is not None else None,
        "fingerprint": finding.fingerprint(),
    }


def _end_line_for(finding: Finding) -> int | None:
    """Return the span end every v2 finding carries, repeating the start line when the rule reported no span.

    The required endLine field makes single-line spans explicit rather than leaving consumers to infer them.

    Args:
        finding: Finding whose reported start and optional end define the published span.

    Returns:
        None without a start line; otherwise a valid reported end or the start line when the end is absent or earlier.
    """
    if finding.line is None:
        return None
    if finding.end_line is not None and finding.end_line >= finding.line:
        return finding.end_line
    return finding.line


def _symbol_ordinal_from(identity: Any) -> int:
    """Return the declaration ordinal the ratified identity hashed, so a consumer can recompute it.

    A symbol-less subject comes from the finding's message and has no declaration ordinal, so the hook reports 0.

    Args:
        identity: Ratified identity carrying a subject, or None when the finding has no identity.

    Returns:
        The integer after the subject's last # if written with ASCII digits, or 0 when no valid suffix is available.
    """
    if identity is None:
        return 0
    subject = identity.subject
    marker = subject.rfind("#")
    if marker < 0:
        return 0
    tail = subject[marker + 1 :]
    # Require ASCII decimal digits so ordinal parsing rejects Unicode forms, including digits int cannot convert.
    return int(tail) if _ASCII_DIGITS.fullmatch(tail) else 0


def _remediation_for(finding: Finding) -> str:
    """Choose remediation supplied by the finding or its rule documentation.

    Args:
        finding: Finding whose nonempty remediation takes precedence over catalogue guidance.

    Returns:
        The supplied remediation, the rule's fix guidance, or generic review guidance for an unknown rule.
    """
    if finding.remediation:
        return finding.remediation
    try:
        return documentation_for_rule(finding.rule_id).fix_guidance
    except KeyError:
        return "Review the finding and adjust the code or configuration deliberately."


def _metadata_for(finding: Finding) -> dict[str, Any]:
    """Copy finding metadata and fill missing threshold-comparison display fields.

    Args:
        finding: Finding whose metadata is copied without changing the original mapping.

    Returns:
        A shallow copy with existing fields preserved. A threshold key enables defaults for direction and unit.
        A missing measured field uses measuredValue when non-None, otherwise the first present metric alias.
        A None alias ends the lookup without adding measured, even if a later alias has a value.
    """
    metadata = dict(finding.metadata)
    if "threshold" not in metadata:
        return metadata
    measured = metadata.get("measuredValue")
    if measured is None:
        measured = _first_present(metadata, _MEASURED_METADATA_KEYS)
    if measured is not None:
        metadata.setdefault("measured", measured)
    metadata.setdefault("direction", metadata.get("thresholdDirection", "above"))
    metadata.setdefault("unit", _unit_for_metadata(finding.rule_id, metadata))
    return metadata


def _unit_for_metadata(rule_id: str, metadata: dict[str, Any]) -> str:
    """Choose the comparison unit from recognised metrics before using the rule fallback.

    Args:
        rule_id: Rule ID whose size prefix supplies a count fallback when no metric determines the unit.
        metadata: Metrics checked in priority order. A None value on the first present line or count alias skips that group.
            Density, volume and score metrics select a unit by key presence.

    Returns:
        The metric's unit label, count for an otherwise unclassified size rule, or value for another rule.
    """
    if _first_present(metadata, _LINE_UNITS_BY_METADATA_KEY) is not None:
        return "lines"
    if "densityPer1000" in metadata:
        return "per_1000_lines"
    if "halsteadVolume" in metadata:
        return "volume"
    if "complexity" in metadata or "cognitive" in metadata or "maintainabilityIndex" in metadata:
        return "score"
    if _first_present(metadata, _COUNT_UNITS_BY_METADATA_KEY) is not None:
        return "count"
    if rule_id.startswith("size."):
        return "count"
    return "value"


def _first_present(metadata: dict[str, Any], keys: tuple[str, ...]) -> Any | None:
    """Read the first requested metadata key that exists, without skipping a None value.

    Args:
        metadata: Mapping that may contain any of the requested keys.
        keys: Candidate keys in lookup-priority order; empty means no lookup succeeds.

    Returns:
        The first existing key's value, including None, or None when every key is absent.
    """
    for key in keys:
        if key in metadata:
            return metadata[key]
    return None


def _is_finding_intersecting_changed_region(finding: Finding, changed: ChangedRegionSet) -> bool:
    """Test a finding against the selected changed file or line span.

    Args:
        finding: Finding whose file is tested directly when its start line is absent.
        changed: Resolved changed files and ranges to compare with the finding.

    Returns:
        Whether its file or reported span intersects the changed scope, using the start when its end is absent or earlier.
    """
    if finding.line is None:
        return changed.is_file_changed(finding.file_path)
    end_line = finding.end_line if finding.end_line is not None and finding.end_line >= finding.line else finding.line
    return changed.has_changed_range(finding.file_path, finding.line, end_line)


def _stable_hash(payload: dict[str, Any]) -> str:
    """Hash a hook identity payload with compact, ASCII-escaped JSON.

    Args:
        payload: Identity fields in their required insertion order, with JSON-serializable values.

    Returns:
        The first 16 lowercase SHA-256 hex characters after ASCII and forward-slash escaping.

    Raises:
        TypeError: If a payload value cannot be encoded as JSON.
        ValueError: If the payload contains a circular reference.
    """
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
    encoded = encoded.replace("/", r"\/")
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]


def _materialize_git_base(
    project_root: Path,
    target_root: Path,
    base_ref: str,
    paths: tuple[str, ...],
    *,
    exact_files: bool,
) -> list[str]:
    """Write selected files from a Git tree into the base-analysis directory.

    Args:
        project_root: Repository from which Git resolves the base ref and reads file blobs.
        target_root: Directory receiving the selected relative paths and their blob bytes.
        base_ref: Git tree or commit ref whose files are materialised; an empty ref reads the index, or HEAD for a file in a merge conflict.
        paths: Git pathspecs selecting files; empty selects the whole tree.
        exact_files: Limit a scoped comparison to named files, even when Git interprets a name as a pattern or directory.

    Returns:
        Project-relative paths actually written beneath target_root; empty when none existed in the base tree.

    Raises:
        ValueError: If a Git command cannot resolve or read the requested tree.
        OSError: If a destination directory or file cannot be written.
    """
    pathspecs = list(paths or (".",))
    list_paths = ["ls-tree", "-r", "--name-only", "-z", base_ref] if base_ref else ["ls-files", "--cached", "-z"]
    tree_paths = _git_paths(project_root, [*list_paths, "--", *pathspecs])
    if exact_files:
        selected = set(paths)
        tree_paths = [path for path in tree_paths if path in selected]
    # During a merge the index holds no single version of a conflicted file, so compare that file with the last commit when it is there.
    conflicted = set() if base_ref else set(conflicted_files(project_root))
    if conflicted:
        committed = set(_git_paths(project_root, ["ls-tree", "-r", "--name-only", "-z", "HEAD", "--", *sorted(conflicted)]))
        tree_paths = [path for path in dict.fromkeys(tree_paths) if path not in conflicted or path in committed]
    materialized_paths: list[str] = []
    # Materialise each tracked base file into the temporary directory, rejecting any path that could escape target_root.
    for relative_path in tree_paths:
        if relative_path.startswith("/") or ".." in Path(relative_path).parts:
            continue
        # The ./ prefix resolves the path from project_root like the listing; with an empty base_ref, :./path reads the index copy.
        version = "HEAD" if relative_path in conflicted else base_ref
        blob = _git_bytes(project_root, ["show", f"{version}:./{relative_path}"])
        target = target_root / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(blob)
        materialized_paths.append(relative_path)
    return materialized_paths


def _git_paths(project_root: Path, args: list[str]) -> list[str]:
    """Run a Git file listing and return its NUL-separated paths verbatim, so names with quotes or non-ASCII characters are not escaped.

    Args:
        project_root: Repository selected through Git's -C option.
        args: Git file listing with ``-z`` to return literal paths.

    Returns:
        Filesystem paths from the listing, without the empty terminator.

    Raises:
        ValueError: If Git cannot start or the command exits unsuccessfully.
    """
    return [os.fsdecode(path) for path in _git_bytes(project_root, args).split(b"\0") if path]


def _git_bytes(project_root: Path, args: list[str], *, reject_warnings: bool = False) -> bytes:
    """Run a Git command and return its raw standard output.

    Args:
        project_root: Repository selected through Git's -C option.
        args: Git subcommand and arguments to execute.
        reject_warnings: Refuse an ambiguous ref even when Git picks a candidate.

    Returns:
        Standard-output bytes from the successful command.

    Raises:
        ValueError: If Git cannot start, exits unsuccessfully or writes to stderr when reject_warnings is set.
    """
    try:
        completed = subprocess.run(
            ["git", "-C", str(project_root), *args],
            check=True,
            capture_output=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ValueError(f"unable to resolve git base for hook diff: {exc}") from exc
    if reject_warnings and completed.stderr.strip():
        raise ValueError("The size comparison requires one unambiguous Git commit.")
    return completed.stdout
