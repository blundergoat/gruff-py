"""Protect every report format from user-visible and serialized contract drift.

The suite feeds one native analysis report through terminal, automation, and
browser renderers so reviewers see consistent findings without schema churn.
"""

import json
from dataclasses import dataclass, replace
from typing import Any

import pytest

from gruffpy.analysis.report import AnalysisReport
from gruffpy.analysis.run_diagnostic import RunDiagnostic
from gruffpy.finding.baseline_identity import finding_identities
from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.reporting.finding_display_filter import FindingDisplayFilter
from gruffpy.reporting.github_annotations_reporter import GithubAnnotationsReporter
from gruffpy.reporting.hotspot_reporter import HotspotReporter
from gruffpy.reporting.html_reporter import HtmlReporter
from gruffpy.reporting.json_reporter import JsonReporter
from gruffpy.reporting.markdown_reporter import MarkdownReporter
from gruffpy.reporting.sarif_reporter import SarifReporter
from gruffpy.reporting.terminal import examples
from gruffpy.reporting.text_reporter import TextReporter
from gruffpy.rule.registry import RuleRegistry
from gruffpy.scoring.score_calculator import ScoreCalculator
from tests.unit.rule.security._helpers import ctx_enabling, default_ctx, make_text_unit


@pytest.mark.parametrize("count", [0, 9, 10, 11])
def test_terminal_examples_are_limited_per_rule(count: int) -> None:
    """Keep all nonlisted findings and limit only listed examples.

    Args:
        count: Number of documentation findings.

    Returns:
        None. Compares both visible and omitted counts.
    """
    rule = "docs.missing-function-docstring"
    docs = tuple(_finding(rule_id=rule, pillar=Pillar.DOCUMENTATION, line=index + 1) for index in range(count))
    security = (_finding(),) * 11
    shown, omitted = examples(docs + security)
    assert shown == [*security, *docs[:10]]
    assert omitted == ({rule: 1} if count > 10 else {})


def test_terminal_order_preserves_ties_and_rejects_unranked_pillars() -> None:
    """Show a security warning first, followed by other errors and then warnings.

    Returns:
        None. Checks example order and unknown rank handling.
    """
    security = _finding(severity=Severity.WARNING)
    size = _finding(pillar=Pillar.SIZE)
    first = _finding(pillar=Pillar.TEST_QUALITY, severity=Severity.WARNING, file_path="a.py")
    tied = replace(first, message="Second in input")
    later = replace(first, file_path="b.py")
    shown, _ = examples((later, first, tied, size, security))
    assert shown == [security, size, first, tied, later]
    with pytest.raises(KeyError, match="coupling"):
        examples((_finding(pillar=Pillar.COUPLING),))


@dataclass(frozen=True, slots=True)
class _FindingSpec:
    """Describe one representative finding shown across reporter journeys.

    Tests override only the user-visible classification or location they need,
    keeping every other finding field stable across format comparisons.
    """

    rule_id: str = "security.disabled-ssl-verification"
    message: str = "TLS certificate verification is disabled."
    file_path: str = "src/app.py"
    line: int | None = 12
    severity: Severity = Severity.ERROR
    pillar: Pillar = Pillar.SECURITY
    end_line: int | None = None
    column: int | None = None
    symbol: str | None = None
    remediation: str | None = None
    secondary_pillars: tuple[Pillar, ...] = ()
    metadata: dict[str, object] | None = None


def _finding(**overrides: Any) -> Finding:
    """Build one reporter finding with concise defaults and selected overrides.

    Args:
        overrides: Finding field replacements; empty input keeps defaults and metadata=None supplies the default eval target.

    Returns:
        Complete finding for reporter input; never None.
    """
    spec = replace(_FindingSpec(), **overrides)
    return Finding(
        rule_id=spec.rule_id,
        message=spec.message,
        file_path=spec.file_path,
        line=spec.line,
        severity=spec.severity,
        pillar=spec.pillar,
        tier=RuleTier.V01,
        confidence=Confidence.HIGH,
        end_line=spec.end_line,
        column=spec.column,
        symbol=spec.symbol,
        remediation=spec.remediation,
        secondary_pillars=spec.secondary_pillars,
        metadata=spec.metadata if spec.metadata is not None else {"target": "eval"},
    )


def _report(
    findings: tuple[Finding, ...] | None = None,
    filters: FindingDisplayFilter | None = None,
    diagnostics: tuple[RunDiagnostic, ...] = (),
) -> AnalysisReport:
    """Build the native report a user would send to each output renderer.

    Args:
        findings: Findings to render; None or empty uses one representative default.
        filters: Optional display filter; None means the user requested no filtering.
        diagnostics: Run diagnostics the report carries; none by default.

    Returns:
        Scored analysis report ready for rendering; never None.
    """
    selected = findings or (_finding(),)
    return AnalysisReport(
        tool_version="0.1.0-test",
        requested_paths=("src",),
        format="json",
        fail_on="none",
        files_discovered=1,
        files_parsed=1,
        ignored_paths=(),
        missing_paths=(),
        diagnostics=diagnostics,
        findings=selected,
        exit_code=0,
        score=ScoreCalculator().calculate(list(selected), 10),
        filters=filters,
    )


_ANALYSIS_RENDERERS = {
    "github": GithubAnnotationsReporter,
    "hotspot": HotspotReporter,
    "html": HtmlReporter,
    "json": JsonReporter,
    "markdown": MarkdownReporter,
    "sarif": SarifReporter,
    "text": TextReporter,
}


def _bounded_deep_scan_report() -> AnalysisReport:
    """Build a report whose only diagnostic is a nonfatal bounded deep scan.

    Returns:
        A report carrying one bounded-deep-scan diagnostic for ``src/large.py``.
    """
    diagnostic = RunDiagnostic(
        type="bounded-deep-scan",
        message=("path=src/large.py; lines=20001; bytes=2000001; maxLines=20000; maxBytes=2000000; override=config"),
        file_path="src/large.py",
        line=1,
        invalidates_run=False,
    )
    return _report(diagnostics=(diagnostic,))


@pytest.mark.parametrize("renderer_name", sorted(_ANALYSIS_RENDERERS), ids=sorted(_ANALYSIS_RENDERERS))
def test_bounded_deep_scan_is_visible_in_every_analysis_renderer(renderer_name: str) -> None:
    """No surface may degrade a file silently, so every renderer states the budget note.

    Args:
        renderer_name: Key of the renderer under test in _ANALYSIS_RENDERERS.

    Returns:
        None. Checks that the selected renderer includes the bounded-scan marker and the config override hint.
    """
    output = _ANALYSIS_RENDERERS[renderer_name]().render(_bounded_deep_scan_report())

    assert "bounded-deep-scan" in output.casefold()
    assert "override=config" in output


def test_bounded_deep_scan_annotates_github_and_notes_sarif() -> None:
    """Check the GitHub notice and SARIF notification for a bounded deep scan.

    Returns:
        None. Checks the GitHub notice prefix, the SARIF success flag, and the notification's note level.
    """
    report = _bounded_deep_scan_report()

    assert "::notice file=src/large.py,title=bounded-deep-scan,line=1::" in GithubAnnotationsReporter().render(report)
    invocation = json.loads(SarifReporter().render(report))["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is True
    assert invocation["toolExecutionNotifications"][0]["level"] == "note"


def test_json_reporter_records_display_filters():
    """Record an active display filter's minimum severity and included rules in the JSON run.

    Returns:
        None. Checks the active flag, warning threshold, and included rule ID in the JSON run.
    """
    report = _report(
        filters=FindingDisplayFilter(
            min_severity=Severity.WARNING,
            include_rules=("security.disabled-ssl-verification",),
        )
    )

    payload = json.loads(JsonReporter().render(report))

    assert payload["run"]["filters"]["active"] is True
    assert payload["run"]["filters"]["minSeverity"] == "warning"
    assert payload["run"]["filters"]["includeRules"] == ["security.disabled-ssl-verification"]


_PARTIAL_PROJECT_CONTEXT_CAVEAT = "partial project scan: project-wide rules may need full-project context"


def _report_with_partial_context(
    scoring_mode: str = "full-project",
    caveat: str = _PARTIAL_PROJECT_CONTEXT_CAVEAT,
) -> AnalysisReport:
    """Build a report carrying the scan caveat and selected scoring mode.

    Args:
        scoring_mode: Existing full-project/diff value shown by score consumers.
        caveat: Scan-context text for human-readable reporters. An empty string still renders scan context with blank caveat text.

    Returns:
        Native report with unchanged findings, score values, and exit code.
    """
    base_report = _report()
    return replace(
        base_report,
        score=replace(base_report.score, scope=scoring_mode),
        partial_context_caveat=caveat,
    )


def test_native_json_scopes_partial_context_under_python_run_extensions() -> None:
    """Keep port-specific caveats outside the shared run field namespace.

    Returns:
        None. Checks that the caveat lives under the Python run extension, scoring stays full-project, and scanScope is absent.
    """
    native_payload = json.loads(JsonReporter().render(_report_with_partial_context()))

    assert native_payload["run"] == {
        "failOn": "none",
        "format": "json",
        "inputs": ["src"],
        "projectRoot": ".",
        "extensions": {"py": {"run": {"partialContextCaveat": _PARTIAL_PROJECT_CONTEXT_CAVEAT}}},
    }
    assert native_payload["score"]["scope"] == "full-project"
    assert "scanScope" not in json.dumps(native_payload)


def test_hotspot_keeps_existing_scope_shape_for_partial_context() -> None:
    """Keep the hotspot payload keys and full-project scope for partial scan context.

    Returns:
        None. Checks the hotspot key set and full-project scope when the report has partial scan context.
    """
    hotspot_payload = json.loads(HotspotReporter().render(_report_with_partial_context()))

    assert set(hotspot_payload) == {
        "schemaVersion",
        "type",
        "limitations",
        "scope",
        "diagnostics",
        "hotspots",
    }
    assert hotspot_payload["scope"] == "full-project"
    assert "scanScope" not in hotspot_payload


def test_text_reporter_keeps_family_contract_block_byte_for_value() -> None:
    """Check the family text format for the masthead, score summary, and finding line.

    Returns:
        None. Checks the masthead prefix, the exact composite and tally lines, and the dash-prefixed finding line.
    """
    rendered_text = TextReporter().render(_report())

    assert rendered_text.startswith("gruff-py 0.1.0-test analyse\n")
    # FAMILY-CONTRACT section 1 freezes the line shape, not the number. The one high-confidence
    # error weighs 12 over ten evaluated files, so the ratified curve scores security 53.85 and the
    # other 11 scored pillars stay at 100: (1153.85 / 12).
    assert ("Composite: A (96.15 / 100)\nFindings: 1 total · 1 error · 0 warning · 0 advisory\n") in rendered_text
    # FAMILY-CONTRACT section 1 requires one dash-prefixed line per finding.
    assert ("- [error] src/app.py:12 security.disabled-ssl-verification - TLS certificate verification is disabled.\n") in rendered_text


@pytest.mark.parametrize("scoring_mode", ("full-project", "diff"), ids=("full", "diff"))
def test_text_reporter_distinguishes_scan_context_from_scoring_mode(
    scoring_mode: str,
) -> None:
    """Give terminal users separate scan-context and scoring-mode labels.

    Args:
        scoring_mode: Existing score mode shown as full-project or diff.

    Returns:
        None. Checks that the scoring-mode label follows the finding and precedes the scan-context caveat.
    """
    rendered_text = TextReporter().render(_report_with_partial_context(scoring_mode))
    detailed_finding_position = rendered_text.index("security.disabled-ssl-verification - TLS certificate verification is disabled.")
    scoring_mode_position = rendered_text.index(f"  Scoring mode: {scoring_mode}")
    scan_context_position = rendered_text.index("Scan context")

    assert f"Scan context\n  Caveat: {_PARTIAL_PROJECT_CONTEXT_CAVEAT}" in rendered_text
    assert f"  Scoring mode: {scoring_mode}" in rendered_text
    assert detailed_finding_position < scoring_mode_position < scan_context_position
    assert "  Scope:" not in rendered_text


@pytest.mark.parametrize("scoring_mode", ("full-project", "diff"), ids=("full", "diff"))
def test_markdown_reporter_distinguishes_scan_context_from_scoring_mode(
    scoring_mode: str,
) -> None:
    """Give pull-request users separate scan-context and scoring-mode labels.

    Args:
        scoring_mode: Existing score mode shown as full-project or diff.

    Returns:
        None. Checks the labeled caveat and score mode in Markdown and verifies that the generic Scope label is absent.
    """
    rendered_markdown = MarkdownReporter().render(_report_with_partial_context(scoring_mode))

    assert f"**Scan context:** {_PARTIAL_PROJECT_CONTEXT_CAVEAT}" in rendered_markdown
    assert f"**Scoring mode:** {scoring_mode}" in rendered_markdown
    assert "**Scope:**" not in rendered_markdown


@pytest.mark.parametrize("scoring_mode", ("full-project", "diff"), ids=("full", "diff"))
def test_html_reporter_distinguishes_scan_context_from_scoring_mode(
    scoring_mode: str,
) -> None:
    """Give browser users separate scan-context and score-mode labels.

    Args:
        scoring_mode: Existing score mode shown as full-project or diff.

    Returns:
        None. Checks the HTML scan-context section, the scoring-mode label and value, and the caveat text.
    """
    rendered_html = HtmlReporter().render(_report_with_partial_context(scoring_mode))

    assert '<section class="chart-section scan-context">' in rendered_html
    assert "scan context" in rendered_html
    assert '<span class="label">scoring mode</span>' in rendered_html
    assert f'<span class="val">{scoring_mode}</span>' in rendered_html
    assert _PARTIAL_PROJECT_CONTEXT_CAVEAT in rendered_html


def test_human_reporters_do_not_invent_full_scan_context_without_caveat() -> None:
    """Omit scan-context claims when the runner supplied no project-rule caveat.

    Returns:
        None. Checks that text, Markdown, and HTML omit their scan-context markers when the report has no caveat.
    """
    full_report = _report()

    rendered_text = TextReporter().render(full_report)
    rendered_markdown = MarkdownReporter().render(full_report)
    rendered_html = HtmlReporter().render(full_report)

    assert "Scan context" not in rendered_text
    assert "**Scan context:**" not in rendered_markdown
    assert 'class="chart-section scan-context"' not in rendered_html


def test_markdown_and_html_escape_partial_context_with_normal_reporter_rules() -> None:
    """Escape untrusted caveat characters before PR or browser presentation.

    Returns:
        None. Checks pipe escaping in Markdown and angle-bracket escaping in HTML.
    """
    report_with_delimiters = _report_with_partial_context(
        caveat="partial | context <outside>",
    )

    rendered_markdown = MarkdownReporter().render(report_with_delimiters)
    rendered_html = HtmlReporter().render(report_with_delimiters)

    assert "**Scan context:** partial \\| context <outside>" in rendered_markdown
    assert "partial | context &lt;outside&gt;" in rendered_html
    assert "partial | context <outside>" not in rendered_html


def test_markdown_reporter_groups_findings_and_escapes_table_pipes():
    """Title the Markdown report and escape the pipe characters in a finding's path and message.

    Returns:
        None. Checks the report heading and escaped pipes in the finding's path and message.
    """
    finding = _finding(message="Do not render | as a table break", file_path="src/a|b.py")

    markdown = MarkdownReporter().render(_report((finding,)))

    assert "# gruff-py report" in markdown
    assert "src/a\\|b.py" in markdown
    assert "Do not render \\| as a table break" in markdown


def test_markdown_reporter_pillars_table_is_canonical_with_seven_columns():
    """Render the Markdown pillars table with seven canonical columns, the two-finding pillar above the one-finding one, and a two-decimal score.

    Returns:
        None. Checks the table header and alignment row, the two fixture rows' order, and two-decimal score formatting.
    """
    findings = (
        _finding(severity=Severity.ERROR, pillar=Pillar.SECURITY),
        _finding(
            rule_id="docs.missing-readme",
            severity=Severity.ADVISORY,
            pillar=Pillar.DOCUMENTATION,
        ),
        _finding(
            rule_id="docs.missing-docstring",
            severity=Severity.WARNING,
            pillar=Pillar.DOCUMENTATION,
        ),
    )

    markdown = MarkdownReporter().render(_report(findings))

    assert "## Pillars" in markdown
    assert "| Pillar | Grade | Score | Findings | Advisory | Warning | Error |" in markdown
    assert "| --- | --- | ---: | ---: | ---: | ---: | ---: |" in markdown
    # Sort: findings DESC then pillar ASC, so documentation (2 findings) precedes
    # security (1 finding).
    documentation_index = markdown.index("| documentation |")
    security_index = markdown.index("| security |")
    assert documentation_index < security_index
    assert "| 100.00 |" in markdown


def test_markdown_reporter_pillars_table_uses_pillar_score_counts():
    """Check that both Markdown pillar rows have seven columns and the expected finding and severity counts.

    Returns:
        None. Checks the row delimiters and the totals, advisories, warnings, and errors for the two fixture pillars.
    """
    findings = (
        _finding(severity=Severity.ERROR, pillar=Pillar.SECURITY),
        _finding(
            rule_id="docs.missing-readme",
            severity=Severity.ADVISORY,
            pillar=Pillar.DOCUMENTATION,
        ),
        _finding(
            rule_id="docs.missing-docstring",
            severity=Severity.WARNING,
            pillar=Pillar.DOCUMENTATION,
        ),
    )

    markdown = MarkdownReporter().render(_report(findings))

    pillar_lines = [line for line in markdown.splitlines() if line.startswith("| documentation |") or line.startswith("| security |")]
    # 7 columns => 8 pipes per row.
    assert all(line.count("|") == 8 for line in pillar_lines)
    documentation_row = next(line for line in pillar_lines if line.startswith("| documentation |"))
    security_row = next(line for line in pillar_lines if line.startswith("| security |"))
    # The trailing cells give total findings, then advisory, warning, and error counts.
    assert documentation_row.endswith("| 2 | 1 | 1 | 0 |")
    assert security_row.endswith("| 1 | 0 | 0 | 1 |")


def test_github_annotations_escape_properties_and_data():
    """Emit an error annotation that escapes the colon and comma in its file property and the percent sign and newline in its message.

    Returns:
        None. Checks the error prefix and the percent-encoded characters in the file property and message.
    """
    finding = _finding(
        message="bad % value\nnext",
        file_path="src/a:b,thing.py",
    )

    output = GithubAnnotationsReporter().render(_report((finding,)))

    assert output.startswith("::error ")
    assert "file=src/a%3Ab%2Cthing.py" in output
    assert "bad %25 value%0Anext" in output


def test_hotspot_reporter_uses_hotspot_schema():
    """Emit the gruff-py.hotspot.v1 hotspot map, listing the default finding's file first.

    Returns:
        None. Checks the hotspot schema version, payload type, and first file against the fixture.
    """
    payload = json.loads(HotspotReporter().render(_report()))

    assert payload["schemaVersion"] == "gruff-py.hotspot.v1"
    assert payload["type"] == "hotspot-map"
    assert payload["hotspots"][0]["file"] == "src/app.py"


# SARIF contract: render from native AnalysisReport and RuleRegistry only; keep
# native rule ids/fingerprints/schema strings intact; sort driver rules by rule
# id; use gruffFingerprint and gruffSchemaVersion shared with gruff-rs; normalize
# artifact URIs; omit rich SARIF constructs until native data exists.
def test_sarif_reporter_emits_rule_metadata_and_fingerprint():
    """Publish SARIF driver metadata, the default result's location, identity and metadata, its rule's metadata and the shared schema and score.

    Returns:
        None. Checks that the result names a driver rule and verifies the SARIF driver, result, rule metadata, schema, and score.
    """
    payload = json.loads(SarifReporter().render(_report()))
    driver = payload["runs"][0]["tool"]["driver"]
    result = payload["runs"][0]["results"][0]
    rule_list = driver["rules"]
    rule_ids = [rule["id"] for rule in rule_list]
    rules = {rule["id"]: rule for rule in rule_list if isinstance(rule, dict)}

    assert result["ruleId"] in rules
    _assert_sarif_driver_metadata(payload, driver, rule_ids)
    _assert_sarif_result_contract(result, rule_ids)
    _assert_sarif_rule_metadata(rules)
    _assert_sarif_shared_contract(payload)


def _assert_sarif_driver_metadata(
    payload: dict[str, Any],
    driver: dict[str, Any],
    rule_ids: list[str],
) -> None:
    """Assert the SARIF version, the driver's name and version, the absent information URI and the sorted rule ids.

    Args:
        payload: SARIF document whose version is checked.
        driver: The payload's tool driver.
        rule_ids: Driver rule ids in published order.

    Returns:
        None. Checks the SARIF and driver versions, driver name, omitted information URI, and sorted rule IDs.

    Raises:
        AssertionError: A checked field differs from the contract.
    """
    assert payload["version"] == "2.1.0"
    assert driver["name"] == "gruff-py"
    assert driver["semanticVersion"] == "0.1.0-test"
    assert "informationUri" not in driver
    assert rule_ids == sorted(rule_ids)


def _baseline_identity(finding: Finding) -> str:
    """Return the durable identity a SARIF result must publish for one finding, ranking it as the run would.

    Args:
        finding: Finding identified as the only one in its run.

    Returns:
        Its baseline identity.

    Raises:
        AssertionError: The finding has no identity.
    """
    named = finding_identities([finding])[0]
    assert named is not None
    return named.identity


def _assert_sarif_result_contract(result: dict[str, Any], rule_ids: list[str]) -> None:
    """Assert the disabled-verification result's rule, rule index, level, message, location, baseline-identity fingerprint and metadata.

    Args:
        result: First SARIF result.
        rule_ids: Driver rule ids, used to check the result's rule index.

    Returns:
        None. Checks the disabled-verification result against the ordered driver rule IDs and the expected finding data and baseline identity.

    Raises:
        AssertionError: A checked field differs from the contract.
    """
    assert result["ruleId"] == "security.disabled-ssl-verification"
    assert result["ruleIndex"] == rule_ids.index("security.disabled-ssl-verification")
    assert result["level"] == "error"
    assert result["message"]["text"] == "TLS certificate verification is disabled."
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/app.py"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 12
    # Code scanning groups alerts by the ratified durable identity, the same name baseline matching reads.
    assert result["partialFingerprints"]["gruffFingerprint"] == _baseline_identity(_report().findings[0])
    assert result["properties"]["metadata"]["target"] == "eval"


def _assert_sarif_rule_metadata(rules: dict[str, dict[str, Any]]) -> None:
    """Assert the disabled-verification rule's six keys, pillar, default severity, default-on state and documentation, and that file length is listed.

    Args:
        rules: Driver rules keyed by id.

    Returns:
        None. Checks the disabled-verification descriptor's keys, defaults, and documentation, plus the presence of the file-length rule.

    Raises:
        AssertionError: A checked field differs from the contract.
    """
    assert set(rules["security.disabled-ssl-verification"]) == {
        "id",
        "name",
        "shortDescription",
        "fullDescription",
        "help",
        "properties",
    }
    assert rules["security.disabled-ssl-verification"]["properties"]["pillar"] == "security"
    assert rules["security.disabled-ssl-verification"]["properties"]["defaultSeverity"] == "error"
    assert rules["security.disabled-ssl-verification"]["properties"]["defaultEnabled"] is True
    assert "documentation" in rules["security.disabled-ssl-verification"]["properties"]
    assert "size.file-length" in rules


def _assert_sarif_shared_contract(payload: dict[str, Any]) -> None:
    """Assert the SARIF run's analysis schema version and composite score, and the JSON report's matching schema version.

    Args:
        payload: SARIF document supplying the run schema version and score under test.

    Returns:
        None. Checks the shared schema version in SARIF and JSON and the composite score in SARIF.

    Raises:
        AssertionError: A checked field differs from the contract.
    """
    assert payload["runs"][0]["properties"]["gruffSchemaVersion"] == "gruff.analysis.v3"
    assert payload["runs"][0]["properties"]["score"] == _report().score.composite.score
    assert json.loads(JsonReporter().render(_report()))["schemaVersion"] == "gruff.analysis.v3"


def _unknown_rule_payload() -> dict[str, Any]:
    """Render SARIF for one warning from a rule the registry does not know.

    Returns:
        The parsed SARIF payload.
    """
    report = _report(
        (
            _finding(
                rule_id="external.custom-rule",
                message="External rule message.",
                severity=Severity.WARNING,
                pillar=Pillar.DESIGN,
                secondary_pillars=(Pillar.MAINTAINABILITY,),
            ),
        )
    )
    return json.loads(SarifReporter().render(report))


def test_unknown_rule_fallback_has_same_shape_as_registry_backed_rule() -> None:
    """Give an unknown rule's SARIF entry the same keys as a registry-backed rule's entry.

    Returns:
        None. Compares the fallback descriptor's top-level keys with those of the registered disabled-verification rule.
    """
    run = _unknown_rule_payload()["runs"][0]
    rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
    assert set(rules["external.custom-rule"]) == set(rules["security.disabled-ssl-verification"])


def test_unknown_rule_fallback_uses_rule_id_for_name_and_descriptions() -> None:
    """Fill an unknown rule's SARIF name and short description with its id, and its full description and help with the finding message.

    Returns:
        None. Checks that the fallback uses the rule ID for the name and short description and the finding message for the other two fields.
    """
    run = _unknown_rule_payload()["runs"][0]
    fallback = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}["external.custom-rule"]
    assert fallback["name"] == "external.custom-rule"
    assert fallback["shortDescription"]["text"] == "external.custom-rule"
    assert fallback["fullDescription"]["text"] == "External rule message."
    assert fallback["help"]["text"] == "External rule message."


def test_unknown_rule_fallback_projects_finding_attributes_into_properties() -> None:
    """Copy an unknown rule's finding classification into its SARIF rule properties as defaults, with no severity key.

    Returns:
        None. Checks the exact fallback properties, including defaultSeverity and the absence of a separate severity key.
    """
    run = _unknown_rule_payload()["runs"][0]
    fallback = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}["external.custom-rule"]
    assert fallback["properties"] == {
        "pillar": "design",
        "tier": "v0.1",
        "defaultSeverity": "warning",
        "confidence": "high",
        "defaultEnabled": True,
        "secondaryPillars": ["maintainability"],
    }
    assert "severity" not in fallback["properties"]


def test_unknown_rule_fallback_result_rule_index_points_to_matching_driver_rule() -> None:
    """Point an unknown rule's SARIF result index at that rule's driver entry.

    Returns:
        None. Resolves the result's rule index and compares the driver entry's ID with the result's rule ID.
    """
    run = _unknown_rule_payload()["runs"][0]
    result = run["results"][0]
    assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == result["ruleId"]


def test_sarif_reporter_projects_registry_thresholds_and_options():
    """Publish a registry rule's single threshold and another rule's options in SARIF rule properties, with no tiered thresholds map.

    Returns:
        None. Checks the scalar file-length threshold, the absence of a tiered map, and the test-length ratio option.
    """
    payload = json.loads(SarifReporter().render(_report()))
    rules = {rule["id"]: rule for rule in payload["runs"][0]["tool"]["driver"]["rules"] if isinstance(rule, dict)}

    assert rules["size.file-length"]["properties"]["threshold"] == 1000
    assert "thresholds" not in rules["size.file-length"]["properties"]
    assert rules["test-quality.test-longer-than-sut"]["properties"]["options"] == {
        "ratio": 2.0,
    }


def test_sarif_reporter_omits_region_when_finding_has_no_line():
    """Omit the SARIF region for a finding without a line, keeping its artifact URI.

    Returns:
        None. Checks that a finding without a line keeps its artifact URI and has no SARIF region.
    """
    payload = json.loads(SarifReporter().render(_report((_finding(line=None),))))

    physical_location = payload["runs"][0]["results"][0]["locations"][0]["physicalLocation"]

    assert physical_location["artifactLocation"]["uri"] == "src/app.py"
    assert "region" not in physical_location


_NATIVE_METADATA_FINDING_LINE = 12
_NATIVE_METADATA_FINDING_COLUMN = 8
_NATIVE_METADATA_FINDING_END_LINE = 15


def _native_metadata_finding_payload() -> dict[str, Any]:
    """Render SARIF for one finding that sets every location field, a symbol, a remediation, a secondary pillar and metadata.

    Returns:
        The parsed SARIF payload.
    """
    finding = _finding(
        line=_NATIVE_METADATA_FINDING_LINE,
        end_line=_NATIVE_METADATA_FINDING_END_LINE,
        column=_NATIVE_METADATA_FINDING_COLUMN,
        symbol="load_user",
        remediation="Use a safe dispatcher.",
        secondary_pillars=(Pillar.MAINTAINABILITY,),
        metadata={"target": "eval", "count": 2},
    )
    return json.loads(SarifReporter().render(_report((finding,))))


def test_sarif_reporter_projects_finding_region_from_native_attributes() -> None:
    """Project a finding's start line, column and end line into its SARIF region.

    Returns:
        None. Compares the exact SARIF region with the fixture's start line, start column, and end line.
    """
    result = _native_metadata_finding_payload()["runs"][0]["results"][0]
    region = result["locations"][0]["physicalLocation"]["region"]
    assert region == {
        "startLine": _NATIVE_METADATA_FINDING_LINE,
        "startColumn": _NATIVE_METADATA_FINDING_COLUMN,
        "endLine": _NATIVE_METADATA_FINDING_END_LINE,
    }


def test_sarif_reporter_projects_finding_classification_into_properties() -> None:
    """Project a finding's severity, pillar, tier, confidence and secondary pillars into its SARIF result properties.

    Returns:
        None. Checks the five classification fields in the result properties against the native finding fixture.
    """
    properties = _native_metadata_finding_payload()["runs"][0]["results"][0]["properties"]
    assert properties["severity"] == "error"
    assert properties["pillar"] == "security"
    assert properties["tier"] == "v0.1"
    assert properties["confidence"] == "high"
    assert properties["secondaryPillars"] == ["maintainability"]


def test_sarif_reporter_projects_finding_remediation_and_metadata() -> None:
    """Project a finding's symbol, remediation and metadata into its SARIF result properties.

    Returns:
        None. Checks the result's symbol, remediation text, and exact metadata against the fixture.
    """
    properties = _native_metadata_finding_payload()["runs"][0]["results"][0]["properties"]
    assert properties["symbol"] == "load_user"
    assert properties["remediation"] == "Use a safe dispatcher."
    assert properties["metadata"] == {"target": "eval", "count": 2}


def test_sarif_reporter_projects_security_taxonomy_without_fingerprint_churn():
    """Publish a rule's CWE, OWASP and severity taxonomy and the finding's source label in SARIF, keeping its baseline-identity fingerprint.

    Returns:
        None. Checks rule taxonomy, security severity and source label in result metadata, and the baseline-identity fingerprint.
    """
    finding = _finding(
        rule_id="security.xxe",
        message="XML parser receives untrusted input.",
        metadata={
            "cwe": ["CWE-611", "CWE-776"],
            "owasp": ["A02:2025-Security Misconfiguration"],
            "securitySeverity": "high",
            "sourceLabel": "xml-input",
            "sinkLabel": "xml-parser",
        },
    )
    payload = json.loads(SarifReporter().render(_report((finding,))))
    run = payload["runs"][0]
    rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
    result = run["results"][0]

    assert rules["security.xxe"]["properties"]["documentation"]["security"] == {
        "cwe": ["CWE-611", "CWE-776"],
        "owasp": ["A02:2025-Security Misconfiguration"],
        "securitySeverity": "high",
    }
    assert result["properties"]["metadata"]["securitySeverity"] == "high"
    assert result["properties"]["metadata"]["sourceLabel"] == "xml-input"
    assert result["partialFingerprints"]["gruffFingerprint"] == _baseline_identity(finding)


def test_sarif_gives_a_symbol_carrying_the_ordinal_separator_no_fingerprint() -> None:
    """Keep a symbol containing # in result properties, but omit its fingerprint to avoid ordinal ambiguity.

    Returns:
        None. Checks that both symbols remain in result properties and that only the ordinary symbol has a fingerprint.
    """
    ordinary = _finding(symbol="example")
    separated = _finding(symbol="example#2", line=20)
    results = json.loads(SarifReporter().render(_report((ordinary, separated))))["runs"][0]["results"]
    by_symbol = {result["properties"]["symbol"]: result for result in results}

    assert by_symbol["example"]["partialFingerprints"]["gruffFingerprint"] == _baseline_identity(ordinary)
    assert "partialFingerprints" not in by_symbol["example#2"]


def test_dependency_security_findings_do_not_leak_raw_references_in_reporters() -> None:
    """Keep raw dependency URL, Git, and local path references out of the checked report formats.

    Returns:
        None. Checks that all three dependency finding kinds are present and scans the selected reports for their raw references.
    """
    findings = tuple(_dependency_security_findings())
    report = _report(findings)
    rendered_outputs = (
        JsonReporter().render(report),
        MarkdownReporter().render(report),
        HtmlReporter().render(report),
        GithubAnnotationsReporter().render(report),
        SarifReporter().render(report),
    )
    leaked = [raw_reference for raw_reference in _RAW_DEPENDENCY_REFERENCES if any(raw_reference in output for output in rendered_outputs)]

    assert {finding.rule_id for finding in findings} == {
        "security.dependency-git-reference",
        "security.dependency-local-path",
        "security.dependency-url-reference",
    }
    assert leaked == []


def test_sensitive_data_findings_do_not_leak_raw_secrets_in_reporters() -> None:
    """Keep the fixture's raw credential values out of every rendered report.

    Returns:
        None. Checks for the expected sensitive-data finding kinds and verifies that all seven outputs omit the raw fixture credentials.
    """
    raw_secrets = (
        "AIza" + "SyA1b2C3d4E5" + "f6G7h8I9j0K1" + "l2M3n4O5p6Q",
        "rem0te" + "Secret!42",
        "abc123" + "def456" + "abc123" + "def456",
        "MIIEv" + ("A" * 120),
    )
    findings = tuple(_sensitive_data_findings())
    report = _report(findings)
    rendered_outputs = (
        TextReporter().render(report),
        JsonReporter().render(report),
        MarkdownReporter().render(report),
        HtmlReporter().render(report),
        GithubAnnotationsReporter().render(report),
        HotspotReporter().render(report),
        SarifReporter().render(report),
    )
    leaked = [raw_secret for raw_secret in raw_secrets if any(raw_secret in output for output in rendered_outputs)]

    assert {
        "sensitive-data.api-key-pattern",
        "sensitive-data.gcp-service-account-key",
        "sensitive-data.url-credentials",
    } <= {finding.rule_id for finding in findings}
    assert leaked == []


_RAW_DEPENDENCY_REFERENCES = (
    "downloads.example.test",
    "github.com/acme",
    "/opt/internal/widget",
)


def _dependency_security_findings() -> list[Finding]:
    """Generate dependency findings from an embedded pyproject.toml for reporter tests.

    Returns:
        List of findings whose rule IDs start with security.dependency-.
    """
    source = """[project]
dependencies = [
    "urlpkg @ https://downloads.example.test/urlpkg-1.0.0.tar.gz",
    "gitpkg @ git+https://github.com/acme/gitpkg.git@main",
    "localpkg @ file:///opt/internal/widget",
]
"""
    return [
        finding
        for finding in RuleRegistry.defaults().analyse(
            [make_text_unit(source, "pyproject.toml")],
            default_ctx(),
        )
        if finding.rule_id.startswith("security.dependency-")
    ]


def _sensitive_data_findings() -> list[Finding]:
    """Generate findings from a synthetic secrets.env fixture for reporter leak checks.

    Returns:
        List of findings whose rule IDs start with sensitive-data.
    """
    google_key = "AIza" + "SyA1b2C3d4E5" + "f6G7h8I9j0K1" + "l2M3n4O5p6Q"
    url_password = "rem0te" + "Secret!42"
    private_key_id = "abc123" + "def456" + "abc123" + "def456"
    private_key_body = "MIIEv" + ("A" * 120)
    private_key_value = "-----BEGIN " + "PRIVATE KEY-----\\n" + private_key_body + "\\n-----END " + "PRIVATE KEY-----\\n"
    source = (
        f"GOOGLE_API_KEY={google_key}\n"
        f"REMOTE=https://deploy:{url_password}@api.example.test/v1\n"
        "{\n"
        '  "type": "service_account",\n'
        f'  "private_key_id": "{private_key_id}",\n'
        f'  "private_key": "{private_key_value}"\n'
        "}\n"
    )
    return [
        finding
        for finding in RuleRegistry.defaults().analyse(
            [make_text_unit(source, "secrets.env")],
            # Two of these rules ship off by default (ADR-029); the leak check must still see their findings.
            ctx_enabling("sensitive-data.api-key-pattern", "sensitive-data.url-credentials"),
        )
        if finding.rule_id.startswith("sensitive-data.")
    ]


def test_sarif_reporter_does_not_emit_stale_contract_keys():
    """Keep the literal names of three retired fingerprint and schema keys out of rendered SARIF.

    Returns:
        None when the assertions pass.
    """
    rendered = SarifReporter().render(_report())
    stale_keys = (
        "partialFingerprints." + "primary",
        "gruffPy" + "Fingerprint",
        "gruffPy" + "SchemaVersion",
    )

    leaked = [key for key in stale_keys if key in rendered]
    assert leaked == [], f"stale SARIF keys leaked into output: {leaked}"


def test_sarif_reporter_normalizes_paths_and_maps_native_severities():
    """Strip a leading ./ and convert backslash separators in SARIF URIs, and map error, warning and advisory to error, warning and note.

    Returns:
        None when the assertions pass.
    """
    report = _report(
        (
            _finding(file_path="./src\\error.py", severity=Severity.ERROR),
            _finding(file_path="./src\\warning.py", severity=Severity.WARNING),
            _finding(file_path="./src\\advisory.py", severity=Severity.ADVISORY),
        )
    )

    payload = json.loads(SarifReporter().render(report))
    results = payload["runs"][0]["results"]
    levels = [result["level"] for result in results]
    uris = [result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for result in results]

    assert levels == ["error", "warning", "note"]
    assert uris == ["src/error.py", "src/warning.py", "src/advisory.py"]
    assert all(not uri.startswith("./") and "\\" not in uri for uri in uris)


def test_sarif_reporter_rule_indexes_point_to_sorted_driver_rules():
    """Sort SARIF driver rules by id and point every result's rule index at its own rule.

    Returns:
        None when the assertions pass.
    """
    payload = json.loads(SarifReporter().render(_report()))
    run = payload["runs"][0]
    rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
    driver_rules = run["tool"]["driver"]["rules"]

    assert rule_ids == sorted(rule_ids)
    mismatched = [
        (result["ruleIndex"], result["ruleId"], driver_rules[result["ruleIndex"]]["id"])
        for result in run["results"]
        if driver_rules[result["ruleIndex"]]["id"] != result["ruleId"]
    ]
    assert mismatched == [], f"rule index ↔ id mismatches: {mismatched}"


def test_html_reporter_escapes_untrusted_values_and_interactive_controls():
    """Check escaped message markup and path quotes, and the interactive report's filter container and findings-list marker.

    Returns:
        None. Checks HTML escaping and the markers for the interactive filters and findings list.
    """
    finding = _finding(
        message='<img src=x onerror=alert(1)> "quote"',
        file_path='src/"evil".py',
    )

    html = HtmlReporter("/workspace/project", interactive=True).render(_report((finding,)))

    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "src/&quot;evil&quot;.py" in html
    assert 'class="finding-filters"' in html
    assert "data-findings-list" in html


def test_html_reporter_pillars_table_is_canonical_with_seven_columns():
    """Render the HTML pillars table with its seven column headers, the two-finding pillar above the one-finding one, and a two-decimal score.

    Returns:
        None when the assertions pass.
    """
    findings = (
        _finding(severity=Severity.ERROR, pillar=Pillar.SECURITY),
        _finding(
            rule_id="docs.missing-readme",
            severity=Severity.ADVISORY,
            pillar=Pillar.DOCUMENTATION,
        ),
        _finding(
            rule_id="docs.missing-docstring",
            severity=Severity.WARNING,
            pillar=Pillar.DOCUMENTATION,
        ),
    )

    html = HtmlReporter().render(_report(findings))

    assert '<table class="pillar-list">' in html
    headers = (
        '<th scope="col">pillar</th>',
        '<th scope="col" class="num">grade</th>',
        '<th scope="col" class="num">score</th>',
        '<th scope="col" class="num">findings</th>',
        '<th scope="col" class="num">advisory</th>',
        '<th scope="col" class="num">warning</th>',
        '<th scope="col" class="num">error</th>',
    )
    header_block = "".join(headers)
    assert header_block in html
    # Sort: findings DESC then pillar ASC, so documentation (2 findings) precedes
    # security (1 finding).
    documentation_index = html.index('"file-path">documentation<')
    security_index = html.index('"file-path">security<')
    assert documentation_index < security_index
    assert ">100.00<" in html


def test_display_filter_applies_minimum_severity_and_rule_filters():
    """Hide findings below the minimum severity or in an excluded rule, and serialise the filter's settings.

    Returns:
        None when the assertions pass.
    """
    findings = (
        _finding(severity=Severity.ERROR),
        _finding(
            rule_id="docs.missing-readme",
            severity=Severity.ADVISORY,
            pillar=Pillar.DOCUMENTATION,
        ),
    )
    display_filter = FindingDisplayFilter(
        min_severity=Severity.WARNING,
        exclude_rules=("security.disabled-ssl-verification",),
    )

    assert display_filter.filter_findings(findings) == []
    assert display_filter.to_dict() == {
        "active": True,
        "minSeverity": "warning",
        "includePillars": [],
        "excludePillars": [],
        "includeRules": [],
        "excludeRules": ["security.disabled-ssl-verification"],
    }
