"""Run analysis for the ``gruff-py hook`` command.

The root CLI registers this command for coding-agent hooks. It selects the scan scope and any Git comparison or baseline.
The command uses ``gruffpy.hook_contract`` to build the ``gruff.hook.v2`` response that hooks read alongside the exit code.
"""

from __future__ import annotations

import sys
from collections import Counter
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import Any, cast

import click

from gruffpy.analysis.analysis_run_request import AnalysisRunRequest
from gruffpy.analysis.baseline import (
    BaselineCollision,
    BaselineError,
    BaselineOptions,
    apply_baseline,
    is_unreviewed_baseline_status,
)
from gruffpy.analysis.changed_region import (
    ChangedRegionSet,
    changed_regions_from_git,
    changed_regions_from_stdin,
    is_finding_location_changed,
    parse_explicit_ranges,
)
from gruffpy.analysis.report import AnalysisReport
from gruffpy.analysis.run_diagnostic import RunDiagnostic
from gruffpy.analysis.runner import collision_diagnostics, run_analysis
from gruffpy.command.check_ignore_verdict import launch_exclusions
from gruffpy.config.exceptions import ConfigError
from gruffpy.finding.confidence import Confidence
from gruffpy.finding.fail_threshold import FailThreshold
from gruffpy.finding.finding import Finding
from gruffpy.finding.output_format import OutputFormat
from gruffpy.finding.severity import Severity
from gruffpy.hook_contract import (
    capabilities_payload,
    changed_files_since_ref,
    config_error_payload,
    fatal_payload,
    hook_payload,
    render_json,
    size_comparison_scope,
    stable_identities_from_git_base,
)
from gruffpy.reporting.finding_display_filter import FindingDisplayFilter
from gruffpy.rule.design.single_implementor_protocol_rule import SingleImplementorProtocolRule


def _apply_hook_decorators(command: Callable[..., Any]) -> Callable[..., Any]:
    """Attach the hook CLI options so the callback can receive the parsed invocation as keyword arguments.

    Args:
        command: The Click callback the options decorate.

    Returns:
        The callback with the hook options attached in reverse declaration order.
    """
    for decorator in reversed(_HOOK_COMMAND_DECORATORS):
        command = decorator(command)
    return command


@dataclass(frozen=True, slots=True)
class _HookComparison:
    """The hook uses these options to select the edited lines and decide which prior findings to hide.

    Attributes:
        changed_ranges: Explicit changed lines, or None.
        diff_refs: All --diff values in order. Ordinary hooks use the last one and size crossings require exactly one.
        baseline: Explicit baseline v3 file, if requested.
        size_crossings: Keep an existing function-length finding in scope if it grew into the upper band.
    """

    changed_ranges: str | None
    diff_refs: tuple[str, ...]
    baseline: Path | None
    size_crossings: bool


@dataclass(frozen=True, slots=True)
class _ExitGate:
    """What the caller asked the hook to block on.

    Severity and confidence are independent floors, so a finding blocks only by
    clearing both. The baseline dimension sits beside them: an unreviewed
    finding blocks whatever its severity, because it is what the edit added.

    Attributes:
        fail_on: Lowest severity that exits 1; ``none`` means no severity does.
        min_confidence: Lowest confidence that reaches the gate.
        fail_on_new: Whether a finding the baseline calls new blocks on its own.
        fail_on_diagnostics: Whether any diagnostic at all blocks.
    """

    fail_on: str
    min_confidence: str
    fail_on_new: bool
    fail_on_diagnostics: bool


_HOOK_COMMAND_DECORATORS: tuple[Callable[[Callable[..., Any]], Callable[..., Any]], ...] = (
    # The flag stays accepted and Choice-validated; the callback never used its value.
    click.option(
        "--format",
        "hook_format",
        type=click.Choice(["json"]),
        default="json",
        expose_value=False,
    ),
    click.option(
        "--report-size-crossings", is_flag=True, help="Report oversized functions entering the upper band with --diff working-tree or a commit ref."
    ),
    click.option("--capabilities", is_flag=True, default=False, help="Emit hook capabilities JSON."),
    click.option(
        "--changed-ranges",
        type=str,
        default=None,
        help='Explicit changed line ranges such as "3-3,8-10".',
    ),
    click.option(
        "--diff", "diff_refs", multiple=True, help="Compare with a Git ref or use working-tree, staged, unstaged, or - for a patch on stdin."
    ),
    click.option(
        "--baseline",
        "hook_baseline_path",
        type=click.Path(path_type=Path),
        default=None,
        help="Path to a gruff.baseline.v3 file from analyse --generate-baseline.",
    ),
    click.option(
        "--config",
        "config_path",
        type=click.Path(path_type=Path),
        default=None,
        help="Path to a gruff YAML or TOML config file.",
    ),
    click.option("--no-config", is_flag=True, default=False, help="Skip config loading."),
    click.option(
        "--deep-scan-budget",
        default="",
        help="Override both deep-scan bounds as LINES:BYTES, or disable with off.",
    ),
    click.option(
        "--include-ignored",
        is_flag=True,
        default=False,
        help="Scan default-ignored and .gitignore paths; config ignores still apply.",
    ),
    click.option(
        "--exclude-rule",
        multiple=True,
        help="Execution-level rule IDs to skip; accepts comma-separated or repeated values.",
    ),
    click.option(
        "--fail-on",
        "fail_on",
        type=click.Choice(["none", "advisory", "warning", "error"]),
        default="none",
        help="Lowest severity that exits 1. The hook default of none keeps findings advisory.",
    ),
    click.option(
        "--min-confidence",
        "min_confidence",
        type=click.Choice(["low", "medium", "high"]),
        default="low",
        help="Lowest confidence that reaches the exit gate, independent of severity.",
    ),
    click.option(
        "--fail-on-new",
        is_flag=True,
        default=False,
        help="Exit 1 when a finding is new against a Git comparison or the applied baseline.",
    ),
    click.option(
        "--fail-on-diagnostics",
        is_flag=True,
        default=False,
        help="Exit 1 when the run reports any diagnostic, however minor.",
    ),
    click.argument("paths", nargs=-1),
)


@click.command("hook", help="Run gruff-py analysis for an agent hook.")
@_apply_hook_decorators
# gruff: disable-next=docs.missing-param-doc -- option help= text documents each flag.
def hook(**kwargs: Any) -> None:
    """Serve the gruff.hook.v2 capabilities probe or execute an agent-hook analysis.

    Args:
        kwargs: Click-parsed hook options and paths; capabilities selects the feature probe.

    Returns:
        No normal return; capabilities and analysis finish through SystemExit.

    Raises:
        SystemExit: With zero for capabilities, otherwise the analysis or validation status.
    """
    # Lazy import avoids a cli <-> cli_hook import cycle at module load.
    from gruffpy.cli import _write_stdout

    # A probe wants the feature list and nothing else, so it is answered before any run is described.
    if bool(kwargs["capabilities"]):
        _write_stdout(render_json(capabilities_payload()))
        sys.exit(0)

    _execute_hook(
        comparison=_HookComparison(
            changed_ranges=cast("str | None", kwargs["changed_ranges"]),
            diff_refs=kwargs["diff_refs"],
            size_crossings=bool(kwargs["report_size_crossings"]),
            baseline=kwargs["hook_baseline_path"],
        ),
        config_path=kwargs["config_path"],
        no_config=bool(kwargs["no_config"]),
        deep_scan_budget=str(kwargs["deep_scan_budget"]),
        include_ignored=bool(kwargs["include_ignored"]),
        exclude_rule=tuple(kwargs["exclude_rule"]),
        gate=_ExitGate(
            fail_on=str(kwargs["fail_on"]),
            min_confidence=str(kwargs["min_confidence"]),
            fail_on_new=bool(kwargs["fail_on_new"]),
            fail_on_diagnostics=bool(kwargs["fail_on_diagnostics"]),
        ),
        paths=tuple(kwargs["paths"]),
    )


def _execute_hook(
    *,
    comparison: _HookComparison,
    config_path: Path | None,
    no_config: bool,
    deep_scan_budget: str,
    include_ignored: bool,
    exclude_rule: tuple[str, ...],
    gate: _ExitGate,
    paths: tuple[str, ...],
) -> None:
    """Run the scan a coding agent requested and publish its hook response.
    The retained findings and diagnostics tell the agent what to fix and whether its gate passed.

    Args:
        comparison: Requested line scope and Git or baseline comparison.
        config_path: Explicit config file, or None to discover the project default.
        no_config: Whether config discovery is disabled.
        include_ignored: Include default-ignored and gitignored paths in discovery while keeping configured ignores in effect.
        deep_scan_budget: Raw budget override from --deep-scan-budget. Empty uses the configured bounds.
        exclude_rule: Execution-level rule ids to skip, comma-separated or repeated.
        gate: What the caller asked the hook to block on.
        paths: Requested hook paths; empty means the current directory.

    Returns:
        Does not return. Sends hook JSON to stdout unless quiet or silent mode suppresses output, then exits with SystemExit.
        Conflicting baseline and diff flags produce a stderr error without JSON.

    Raises:
        SystemExit: Exit code 2 for conflicting baseline and diff flags or a caught ConfigError, BaselineError or ValueError.
            Otherwise uses the gate-selected exit code.
    """
    # Lazy import avoids a cli <-> cli_hook import cycle at module load.
    from gruffpy.cli import _path_for_root, _project_root_from_targets, _targets_for_root, _write_stdout

    changed_ranges, hook_baseline_path = comparison.changed_ranges, comparison.baseline
    diff_ref = comparison.diff_refs[-1] if comparison.diff_refs else ""
    if comparison.size_crossings and not _has_valid_size_comparison(comparison, gate, diff_ref):
        _write_stdout(render_json(fatal_payload("usage-error", "--report-size-crossings requires only --diff working-tree or a commit ref.")))
        sys.exit(2)

    # The hook uses one comparison source so each finding has a clear reason for staying visible.
    if hook_baseline_path is not None and diff_ref:
        click.echo("--baseline and --diff cannot be combined in hook mode.", err=True)
        sys.exit(2)

    try:
        project_root = _project_root_from_targets(paths)
        scan_paths = _targets_for_root(project_root, paths)
        base_sizes: dict[tuple[str, int], Finding | None] | None = None
        changed_regions: ChangedRegionSet | None
        if comparison.size_crossings:
            diff_ref, changed_regions = size_comparison_scope(project_root, diff_ref)
            base_sizes = {}
        else:
            changed_regions = _hook_changed_regions(project_root, diff_ref, scan_paths)
        # A piped patch selects lines but cannot identify prior findings for a new-only gate.
        if diff_ref == "-" and gate.fail_on_new:
            raise BaselineError("--fail-on-new requires a Git comparison or --baseline. A patch from stdin supplies changed lines only.")
        # A Git or stdin diff supplies the files to parse. Explicit line ranges use the requested scan paths.
        changed_source_files = _hook_source_files(project_root, diff_ref, changed_regions) if changed_ranges is None else None
        if changed_source_files is not None and (comparison.size_crossings or changed_regions is None):
            # Changed files alone cannot show how many classes implement a protocol.
            exclude_rule = (*exclude_rule, SingleImplementorProtocolRule.ID)
        report = _run_hook_analysis(
            source_file_scope=changed_source_files,
            project_root=project_root,
            paths=scan_paths,
            config_path=config_path,
            no_config=no_config,
            include_ignored=include_ignored,
            exclude_rule=exclude_rule,
            deep_scan_budget=deep_scan_budget,
        )
        base_identities: Counter[str] | None = None
        # Preserve a fatal live diagnostic, such as a syntax error in a changed file, before attempting the Git comparison.
        if report.exit_code != 2:
            if comparison.size_crossings and any(diagnostic.type == "bounded-deep-scan" for diagnostic in report.diagnostics):
                raise ValueError("Current scan exceeded deep-scan budget; cannot compare function sizes.")
            base_identities = _hook_base_identities(
                project_root=project_root,
                paths=scan_paths,
                source_file_scope=report.scoped_source_paths if changed_source_files is not None else None,
                diff_ref=diff_ref,
                base_sizes=base_sizes,
                config_path=config_path,
                no_config=no_config,
                include_ignored=include_ignored,
                deep_scan_budget=deep_scan_budget,
                exclude_rule=exclude_rule,
            )
        applied_path = _path_for_root(project_root, hook_baseline_path) if report.exit_code != 2 else None
        findings = _findings_before_display_filtering(report) if report.exit_code != 2 else ()
        if changed_ranges is not None:
            changed_regions = parse_explicit_ranges(tuple(sorted(report.scoped_source_paths or ())), changed_ranges)
        retained_findings, baseline_statuses, collisions = _apply_hook_baseline(
            findings,
            applied_path,
            project_root=project_root,
            changed=changed_regions if changed_ranges is not None else None,
        )
        payload = hook_payload(
            _with_hook_findings(report, retained_findings, collision_diagnostics(collisions)),
            paths=paths or (".",),
            changed_regions=changed_regions,
            base_stable_identities=base_identities,
            base_sizes=base_sizes,
            mode=_run_mode(changed_ranges, diff_ref),
            baseline_path=str(applied_path) if applied_path is not None else None,
            baseline_statuses=baseline_statuses,
            suppressions=report.suppressions,
        )
    except ConfigError as exc:
        # An incompatible config schema gives the calling agent a configuration diagnostic and exit 2.
        _write_stdout(render_json(config_error_payload(exc)))
        sys.exit(2)
    except BaselineError as exc:
        # An unusable baseline, or `--fail-on-new` with `--diff -`, gives the agent a fatal baseline diagnostic and exit 2 before any findings.
        _write_stdout(render_json(fatal_payload("baseline", str(exc))))
        click.echo(str(exc), err=True)
        sys.exit(2)
    except ValueError as exc:
        # A bad `--changed-ranges=10-3`, or stdin that is not a patch under `--diff -`, gives the agent a changed-region error and exit 2.
        _write_stdout(render_json(fatal_payload("changed-region", str(exc))))
        click.echo(str(exc), err=True)
        sys.exit(2)

    _write_stdout(render_json(payload))
    sys.exit(_hook_exit_code(payload, gate, has_diff_comparison=base_identities is not None))


def _has_valid_size_comparison(comparison: _HookComparison, gate: _ExitGate, diff_ref: str) -> bool:
    """Report whether hook options request one unambiguous commit or working-tree base for size-crossing comparison.

    Args:
        comparison: Diff, range, and baseline options parsed for the hook command.
        gate: Exit-gate options parsed for the hook command.
        diff_ref: Last supplied ``--diff`` selector, or empty string when omitted.

    Returns:
        True only when one non-range commit or ``working-tree`` selector is supplied without incompatible options.
    """
    return (
        len(comparison.diff_refs) == 1
        and diff_ref not in {"", "-", "staged", "unstaged"}
        and ".." not in diff_ref
        and not diff_ref.endswith(("^!", "^@"))
        and not diff_ref.rstrip("0123456789").endswith("^-")
        and comparison.changed_ranges is None
        and comparison.baseline is None
        and not gate.fail_on_new
    )


def _hook_changed_regions(project_root: Path, diff_ref: str, paths: tuple[str, ...]) -> ChangedRegionSet | None:
    """Read the changed files and lines for ``hook --diff staged``, ``unstaged`` or ``-`` before the scan starts.

    Args:
        project_root: Reporting root used by the live scan and Git comparison.
        diff_ref: Diff selector. A dash reads a patch from stdin.
        paths: Requested source paths that limit Git diff output.

    Returns:
        Changed files and lines for these three selectors; None for any other value, so a Git ref keeps the existing base comparison.

    Raises:
        ValueError: If Git cannot read the scope, a staged file also has unstaged edits, or stdin is not a patch.
    """
    # Reached by `hook --diff -`: stdin that is not a unified diff stops the run with a changed-region error and exit 2.
    if diff_ref == "-":
        from gruffpy.cli import _read_diff_patch

        patch = _read_diff_patch(diff_ref)
        return changed_regions_from_stdin(project_root, patch)
    if diff_ref in {"staged", "unstaged"}:
        return changed_regions_from_git(project_root, diff_ref, paths)
    return None


def _hook_source_files(project_root: Path, diff_ref: str, changed_regions: ChangedRegionSet | None) -> frozenset[str] | None:
    """Pick the changed files that a hook run may parse.

    Args:
        project_root: Reporting root used by the live scan and Git comparison.
        diff_ref: Diff selector, or an empty string when omitted.
        changed_regions: Files and lines already read for a staged, unstaged, stdin or size comparison.

    Returns:
        Project-relative names, or None when no diff was requested.

    Raises:
        ValueError: If the ref does not name one tree or Git cannot list the changes.
    """
    if changed_regions is not None:
        return frozenset(changed_regions.changed_files)
    # A comparison with a ref limits files, not lines, so changed_regions stays None and the base scan decides which findings are new.
    return changed_files_since_ref(project_root, diff_ref) if diff_ref else None


def _findings_before_display_filtering(report: AnalysisReport) -> tuple[Finding, ...]:
    """Select the findings available to the hook before display filtering.

    A minimumSeverity display floor controls what readers see while the hook still gates on the findings available before presentation.

    Args:
        report: Run report holding the displayed findings and any saved pre-display findings.

    Returns:
        The pre-display findings when recorded, otherwise the report's displayed findings.
    """
    findings = report.machine_context.summary_findings
    # An empty saved list means the scan found nothing. Only an absent list falls back to rendered findings.
    return report.findings if findings is None else findings


def _with_hook_findings(
    report: AnalysisReport,
    findings: tuple[Finding, ...],
    extra_diagnostics: list[RunDiagnostic] | tuple[RunDiagnostic, ...] = (),
) -> AnalysisReport:
    """Prepare the report for hook rendering with the findings that passed baseline matching.
    Keep scan diagnostics and audit details so the agent can see what affected the verdict.

    Args:
        report: The analysis report the run produced.
        findings: Replacement findings for hook output; an empty tuple publishes no findings.
        extra_diagnostics: Additional diagnostics (such as baseline-collision notes) to append; empty leaves the report's diagnostics unchanged.

    Returns:
        A copy with the findings selected for hook output and any extra diagnostics appended.
    """
    diagnostics = (*report.diagnostics, *extra_diagnostics) if extra_diagnostics else report.diagnostics
    return replace(report, findings=findings, diagnostics=diagnostics)


def _run_mode(changed_ranges: str | None, diff_ref: str) -> str:
    """Label the hook run audit so consumers can identify its filtering mode.

    Args:
        changed_ranges: Raw --changed-ranges text, None when unset.
        diff_ref: Raw --diff ref, empty when unset.

    Returns:
        changed-ranges for explicit ranges, diff for a Git comparison without explicit ranges, or full when neither was requested.
    """
    # When both selectors are supplied, the run audit names the explicit ranges.
    if changed_ranges is not None:
        return "changed-ranges"
    return "diff" if diff_ref else "full"


def _apply_hook_baseline(
    findings: tuple[Finding, ...],
    baseline_path: Path | None,
    *,
    project_root: Path,
    changed: ChangedRegionSet | None = None,
) -> tuple[tuple[Finding, ...], dict[int, str], tuple[BaselineCollision, ...]]:
    """Apply a ``--baseline`` file, classifying every finding it covers.

    The hook applies the v3 baseline written by analyse --generate-baseline and refuses incompatible schemas or language ports.

    Args:
        findings: Findings this run produced; an empty tuple still validates the baseline file when one is named.
        project_root: Root used by the live scan and its baseline identities.
        baseline_path: File the caller named via ``--baseline``, or None to skip file-based baseline matching.
        changed: Explicit ranges used to spend baseline credit on untouched lines first.

    Returns:
        Gated findings, baseline statuses keyed by ``id``, and identity collisions (empty when baseline_path is None).

    Raises:
        BaselineError: When the file is missing, malformed, in another schema, or written by another port.
    """
    # With no baseline named, every finding stands and none carries a status a consumer could misread as reviewed.
    if baseline_path is None:
        return findings, {}, ()

    # When the caller scopes the hook with --changed-ranges, spend reviewed counts on untouched lines first so edited lines stay visible.
    is_changed = (lambda finding: is_finding_location_changed(finding, changed)) if (changed is not None and changed.active) else None
    result = apply_baseline(
        project_root=project_root,
        path=baseline_path,
        findings=findings,
        source="explicit",
        is_in_changed_region=is_changed,
    )
    return tuple(result.findings), result.statuses, result.collisions


def _hook_exit_code(
    payload: dict[str, object],
    gate: _ExitGate,
    *,
    has_diff_comparison: bool = False,
) -> int:
    """Decide what the hook tells the calling agent, from the findings it published.

    Findings removed by changed-region or baseline filtering cannot block; published diagnostics can block when their gate is enabled.

    Args:
        payload: The published hook report.
        gate: What the caller asked the hook to block on.
        has_diff_comparison: Whether ``--diff`` subtracted base-tree findings, making every published survivor new.

    Returns:
        2 when the run has a fatal diagnostic, 1 when the enabled gate is reached, and 0 otherwise.
    """
    diagnostics = payload.get("diagnostics")
    # A list is available in a normal hook response. A missing diagnostic section cannot block on its own.
    if isinstance(diagnostics, list):
        # A failed scan takes priority over any finding or diagnostic gate the user enabled.
        if any(isinstance(item, dict) and item.get("severity") == "fatal" for item in diagnostics):
            return 2
        # A caller can opt to block on degraded scans, such as files checked only as text.
        if gate.fail_on_diagnostics and diagnostics:
            return 1

    rows = payload.get("findings")
    # Without a findings list, there is no published finding for the agent to act on.
    if not isinstance(rows, list):
        return 0

    severity_floor = FailThreshold(gate.fail_on)
    confidence_floor = Confidence(gate.min_confidence)

    # Any finding in the response can block according to the caller's settings.
    for row in rows:
        # Shape checks keep an invalid row from being mistaken for a published finding.
        if not isinstance(row, dict):
            continue
        # Block on any unreviewed baseline finding (new, collision, or notEligible) or any survivor of a valid --diff comparison.
        baseline_status = row.get("baselineStatus")
        if gate.fail_on_new and (has_diff_comparison or is_unreviewed_baseline_status(baseline_status if isinstance(baseline_status, str) else None)):
            return 1
        severity = Severity(str(row["severity"]))
        confidence = Confidence(str(row["confidence"]))
        # The ordinary gate needs both the chosen severity and confidence so a heuristic can remain advisory.
        if severity_floor.is_triggered_by(severity) and confidence.meets(confidence_floor):
            return 1

    return 0


def _split_repeated_csv(values: tuple[str, ...]) -> tuple[str, ...]:
    """Expand repeated comma-separated rule selections without duplicate entries.

    Args:
        values: Repeated CLI values, each of which may contain comma-separated rule IDs.

    Returns:
        Trimmed, nonempty selections in first-seen order; empty when no selection remains.
    """
    items: list[str] = []
    for value in values:
        for item in value.split(","):
            stripped = item.strip()
            if stripped:
                items.append(stripped)
    return tuple(dict.fromkeys(items))


def _run_hook_analysis(
    *,
    source_file_scope: frozenset[str] | None,
    project_root: Path,
    paths: tuple[str, ...],
    config_path: Path | None,
    no_config: bool,
    include_ignored: bool,
    exclude_rule: tuple[str, ...],
    deep_scan_budget: str,
) -> AnalysisReport:
    """Analyse the working tree for hook output with baseline matching disabled.

    Args:
        project_root: Reporting root shared with analyse and the base comparison.
        source_file_scope: Files selected by the diff. None leaves discovery unrestricted and an empty set skips parsing.
        paths: Source paths resolved for that root.
        config_path: Explicit configuration file, or None for discovery when configuration loading is enabled.
        no_config: Uses registry defaults when true. An explicit config_path with this flag records a config-error diagnostic.
        include_ignored: Whether default-ignored and Git-ignored paths enter discovery.
        exclude_rule: Repeated or comma-separated rule IDs to exclude before rule execution.
        deep_scan_budget: Raw deep-scan override; empty retains the configured bounds.

    Returns:
        The working-tree analysis report for subsequent hook filtering and projection.

    Raises:
        ConfigError: If the analysis configuration cannot be loaded or validated, or the deep-scan override is invalid.
    """
    return run_analysis(
        AnalysisRunRequest(
            source_file_scope=source_file_scope,
            retain_source_paths=True,
            launch_exclusions=launch_exclusions(project_root, config_path, no_config),
            paths=paths,
            config_path=config_path,
            no_config=no_config,
            output=OutputFormat.JSON,
            fail_threshold=FailThreshold.NONE,
            include_ignored=include_ignored,
            project_root=project_root,
            display_filter=FindingDisplayFilter(),
            baseline=BaselineOptions(disabled=True),
            execution_exclude_rules=_split_repeated_csv(exclude_rule),
            deep_scan_budget=deep_scan_budget,
        )
    )


def _hook_base_identities(
    *,
    project_root: Path,
    paths: tuple[str, ...],
    source_file_scope: frozenset[str] | None,
    diff_ref: str,
    base_sizes: dict[tuple[str, int], Finding | None] | None,
    config_path: Path | None,
    no_config: bool,
    include_ignored: bool,
    deep_scan_budget: str,
    exclude_rule: tuple[str, ...],
) -> Counter[str] | None:
    """Count earlier occurrences for a Git diff and collect prior sizes when requested.

    A baseline file uses the separate v3 matcher. It has no line measurements to compare.

    Args:
        project_root: Same root used to identify findings in the live scan.
        paths: Requested paths to read from the base tree; empty selects its whole tree.
        source_file_scope: Live discovery's accepted files. None uses the requested paths and an empty set has no prior findings.
        diff_ref: Git selector or pinned commit. A dash or an empty value skips the base scan.
        base_sizes: Pass an empty dict to collect prior sizes by declaration, or None to skip collection.
        config_path: Explicit configuration file, or None to discover the working-tree default.
        no_config: Whether automatic configuration discovery is disabled.
        include_ignored: Whether default-ignored and Git-ignored base paths enter discovery.
        deep_scan_budget: Raw deep-scan override forwarded to keep base and working-tree bounds aligned.
        exclude_rule: Invocation rule exclusions, shared with the working-tree scan.

    Returns:
        Counts of the base tree's hook identities, or None without a Git comparison.

    Raises:
        ValueError: If Git cannot resolve or read the requested base.
        ConfigError: If the base analysis configuration cannot be loaded or validated.
    """
    # A piped patch identifies changed lines without choosing a base tree to replay.
    if diff_ref and diff_ref != "-":
        # An empty diff has no prior findings to subtract.
        if source_file_scope is not None and not source_file_scope:
            return Counter()
        replay = partial(
            stable_identities_from_git_base,
            project_root=project_root,
            paths=paths,
            diff_ref=diff_ref,
            base_sizes=base_sizes,
            config_path=config_path,
            no_config=no_config,
            include_ignored=include_ignored,
            deep_scan_budget=deep_scan_budget,
            execution_exclude_rules=_split_repeated_csv(exclude_rule),
        )
        if source_file_scope is not None and diff_ref not in {"staged", "unstaged"}:
            # Read every requested base file, so an old finding stays old when only part of its cause changed. An unrelated base file can be
            # broken or have a name that reports cannot show. In that case, compare only the changed files.
            with suppress(ConfigError, ValueError):
                return replay(source_file_scope=None)
        return replay(source_file_scope=source_file_scope)
    return None
