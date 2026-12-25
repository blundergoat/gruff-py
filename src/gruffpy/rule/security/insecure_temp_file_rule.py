"""``security.insecure-temp-file`` - race-prone temp-file APIs and hardcoded /tmp paths.

Two unsafe patterns:

- ``tempfile.mktemp()`` - returns a path without creating the file, leaving
  a TOCTOU window in which an attacker can pre-create the path (often as a
  symlink). The replacement is ``tempfile.mkstemp()`` /
  ``tempfile.NamedTemporaryFile()``, which atomically create the file.
- Hardcoded ``/tmp/`` or ``/var/tmp/`` string literals passed to file APIs
  (``open``, ``Path``, ``shutil.copyfile`` / ``copy`` / ``move``,
  ``os.remove`` / ``unlink``). ``/tmp`` is world-writeable; predictable
  filenames there enable symlink and race attacks. The replacement is one of
  the atomic temp-file APIs above or ``tempfile.TemporaryDirectory()``, which
  create the entry under an unpredictable name.
"""

import ast

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule
from gruffpy.rule.security._security_metadata import finding_security_metadata
from gruffpy.rule.security._security_node_helper import call_target_name, qualified_call_name, scopes_with_imports

_TMP_PREFIXES: tuple[str, ...] = ("/tmp/", "/var/tmp/")
_FILE_API_LEAVES: frozenset[str] = frozenset({"open", "copyfile", "copy", "copy2", "move", "remove", "unlink", "rename"})
_PATH_CONSTRUCTORS: frozenset[str] = frozenset({"Path", "PurePath", "PosixPath", "PurePosixPath"})
_SOURCE_NEEDLES: tuple[str, ...] = ("mktemp", "/tmp/", "/var/tmp/")
_MKTEMP_REMEDIATION = (
    "Use `tempfile.NamedTemporaryFile()` or `tempfile.mkstemp()` - both "
    "atomically create the file, eliminating the TOCTOU window that "
    "`mktemp()` leaves open."
)
_HARDCODED_TMP_REMEDIATION = (
    "Create the file with `tempfile.NamedTemporaryFile()`, `tempfile.mkstemp()` "
    "or `tempfile.TemporaryDirectory()` instead of a hardcoded `/tmp/...` path. "
    "These create the entry atomically under an unpredictable name, which blocks "
    "symlink and race attacks on the world-writable directory."
)


class InsecureTempFileRule(Rule):
    """Detect tempfile.mktemp() and hardcoded /tmp/ paths in file-API calls."""

    ID = "security.insecure-temp-file"

    def definition(self) -> RuleDefinition:
        """Describe the insecure-temp-file rule as a medium-confidence WARNING.

        Predictable temporary paths can race with other processes; legitimate fixed-path uses lower confidence.

        Returns:
            Definition for the insecure-temp-file rule under the security
            pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Insecure temporary file",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.MEDIUM,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag calls to tempfile.mktemp, under whatever name it was imported.

        Also flag supported file and path calls with positional string literals starting with /tmp/ or /var/tmp/.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            At most one finding per matched call, or an empty list when parsing is unavailable or no call matches.
        """
        if unit.tree is None or not any(needle in unit.source for needle in _SOURCE_NEEDLES):
            return []
        definition = self.definition()
        findings: list[Finding] = []
        for _, nodes, aliases in scopes_with_imports(unit.tree):
            for node in nodes:
                if not isinstance(node, ast.Call):
                    continue
                finding = _finding_for_call(unit, definition, node, qualified_call_name(node, aliases))
                if finding is not None:
                    findings.append(finding)
        return findings


def _finding_for_call(
    unit: AnalysisUnit,
    definition: RuleDefinition,
    call: ast.Call,
    imported_target: str | None,
) -> Finding | None:
    """Choose a temporary-file finding from the call target and literal arguments.

    Args:
        unit: Source unit supplying the finding's file path.
        definition: Rule metadata to attach to a matching call.
        call: Call expression to classify.
        imported_target: Dotted name of the called function when an import supplies it.

    Returns:
        A mktemp or hardcoded-path finding, or None when neither call shape matches.
    """
    target = call_target_name(call)
    if "tempfile.mktemp" in (imported_target, target):
        return _build_mktemp_finding(definition, unit, call)
    leaf = target.split(".")[-1] if target else None
    if leaf in _FILE_API_LEAVES or leaf in _PATH_CONSTRUCTORS:
        prefix_match = _hardcoded_temp_argument(call)
        if prefix_match is not None:
            return _build_temp_path_finding(definition, unit, call, leaf or "?", prefix_match)
    return None


def _hardcoded_temp_argument(call: ast.Call) -> str | None:
    """Find the first positional string literal with a configured temporary-directory prefix.

    Args:
        call: Call whose positional arguments are inspected in source order.

    Returns:
        The matching literal value, or None when no positional string has a configured prefix.
    """
    for arg in call.args:
        if not isinstance(arg, ast.Constant) or not isinstance(arg.value, str):
            continue
        if arg.value.startswith(_TMP_PREFIXES):
            return arg.value
    return None


def _build_mktemp_finding(
    definition: RuleDefinition,
    unit: AnalysisUnit,
    call: ast.Call,
) -> Finding:
    """Build the finding for a matched mktemp call.

    Args:
        definition: Rule metadata supplying identity and classification.
        unit: Source unit supplying the displayed file path.
        call: Matched call supplying the start and end lines.

    Returns:
        A finding with the mktemp remediation and temporary-file-creation metadata.
    """
    return Finding(
        rule_id=definition.id,
        message=("`tempfile.mktemp()` returns a path without creating the file - TOCTOU race risk."),
        file_path=unit.file.display_path,
        line=call.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=call.end_lineno,
        remediation=_MKTEMP_REMEDIATION,
        secondary_pillars=definition.secondary_pillars,
        metadata={
            "shape": "mktemp",
            **finding_security_metadata(
                definition.id,
                source_label="filesystem",
                sink_label="temp-file-creation",
            ),
        },
    )


def _build_temp_path_finding(
    definition: RuleDefinition,
    unit: AnalysisUnit,
    call: ast.Call,
    leaf: str,
    matched_literal: str,
) -> Finding:
    """Build the finding for a file call with a hardcoded temporary path.

    Args:
        definition: Rule metadata supplying identity and classification.
        unit: Source unit supplying the displayed file path.
        call: Matched call supplying the start and end lines.
        leaf: Terminal call name to display in the message.
        matched_literal: First matching path literal, included in the message and metadata.

    Returns:
        A finding describing the literal path and temporary-file-path sink.
    """
    return Finding(
        rule_id=definition.id,
        message=(f"`{leaf}('{matched_literal}'...)` uses a hardcoded world-writeable tmp path - symlink / race risk."),
        file_path=unit.file.display_path,
        line=call.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=call.end_lineno,
        remediation=_HARDCODED_TMP_REMEDIATION,
        secondary_pillars=definition.secondary_pillars,
        metadata={
            "shape": "hardcoded-tmp-path",
            "path": matched_literal,
            **finding_security_metadata(
                definition.id,
                source_label="filesystem",
                sink_label="temp-file-path",
            ),
        },
    )
