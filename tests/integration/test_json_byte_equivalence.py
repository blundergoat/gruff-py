import json
import shutil
import subprocess

import pytest

from gruffpy.analysis.report import AnalysisReport
from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.reporting.finding_display_filter import FindingDisplayFilter
from gruffpy.reporting.json_reporter import JsonReporter, render_indented
from gruffpy.scoring.score_calculator import ScoreCalculator
from gruffpy.source.discovery import IgnoredPath


def test_indented_json_matches_standard_encoder() -> None:
    """Check nested values, escaping and the report's whole-number conversion.

    Returns:
        None. Compares text before any JSON parser can discard whitespace or reorder keys.
    """
    key = 'quote"\\\t\n/é🐐'
    values = [None, False, True, {}, [], (), {"zero": -0.0, "whole": 12.0, "fraction": 2.125}]
    payload = {key: (key, values), "int": -3, "nested": {"empty": None, "text": key}}
    expected = {key: (key, [*values[:-1], {"zero": 0, "whole": 12, "fraction": 2.125}]), "int": -3, "nested": payload["nested"]}

    assert render_indented(payload) == json.dumps(expected, indent=4)


@pytest.mark.skipif(
    shutil.which("php") is None,
    reason="php binary not available for JSON byte-equivalence check",
)
def test_json_reporter_matches_php_json_encoding_flags():
    """Render the JSON report as the same text as PHP's pretty-printed, unescaped-slash re-encoding of that payload.

    Skipped when no ``php`` binary is on the path.

    Returns:
        None. Compares the full Python report text with PHP's re-encoded text.
    """
    php = shutil.which("php")
    assert php is not None  # Narrow the separate lookup to the executable path the encoder requires.
    report = _fixture_report()
    python_json = JsonReporter().render(report)
    php_json = _php_pretty_json(php, python_json)

    assert php_json == python_json


def test_json_reporter_emits_stable_identity_adjacent_to_fingerprint():
    """Check that JSON publishes the finding's computed 16-character stableIdentity as specified by ADR-020.

    Returns:
        None. Checks the computed stable identity and its rendering in the JSON report.
    """
    report = _fixture_report()
    python_json = JsonReporter().render(report)
    finding_payload = report.findings[0].to_dict()
    assert finding_payload["stableIdentity"] == report.findings[0].stable_identity()
    assert f'"stableIdentity": "{finding_payload["stableIdentity"]}"' in python_json
    assert len(finding_payload["stableIdentity"]) == 16


def _fixture_report() -> AnalysisReport:
    """Build a one-finding report that exercises Unicode text, a path in metadata, an ignored path and a rule filter.

    Returns:
        The analysis report, with its score calculated over that one finding and ten files.
    """
    finding = Finding(
        rule_id="security.dangerous-function-call",
        message='Dangerous call in path src/example.py with unicode "caf\u00e9".',
        file_path="src/example.py",
        line=12,
        severity=Severity.ERROR,
        pillar=Pillar.SECURITY,
        tier=RuleTier.V01,
        confidence=Confidence.HIGH,
        symbol="module.run",
        remediation="Avoid dynamic execution.",
        metadata={"target": "eval", "path": "src/example.py"},
    )
    findings = (finding,)
    return AnalysisReport(
        tool_version="0.1.0-test",
        requested_paths=("src/example.py",),
        format="json",
        fail_on="none",
        files_discovered=1,
        files_parsed=1,
        ignored_paths=("vendor/package.py",),
        ignored_path_details=(IgnoredPath(path="vendor/package.py", source="config", pattern="vendor/**"),),
        missing_paths=("missing.py",),
        diagnostics=(),
        findings=findings,
        exit_code=0,
        score=ScoreCalculator().calculate(list(findings), 10),
        filters=FindingDisplayFilter(include_rules=("security.dangerous-function-call",)),
    )


def _php_pretty_json(php: str, json_payload: str) -> str:
    """Decode a JSON payload in PHP and re-encode it with pretty printing and unescaped slashes.

    Args:
        php: Path of the PHP executable.
        json_payload: JSON text passed to PHP on standard input.

    Returns:
        PHP's re-encoded JSON, ending with a newline.

    Raises:
        subprocess.CalledProcessError: PHP exits non-zero, including when the payload is not valid JSON.
    """
    code = (
        "$payload = json_decode(stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);"
        "echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL;"
    )
    result = subprocess.run(
        [php, "-r", code],
        input=json_payload,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout
