"""``security.path-traversal`` - filesystem sinks reached by user-controlled paths.

When user-controlled input flows into a file-API call (``open``,
``shutil.copyfile``, ``pathlib.Path(...).read_text()``), the path can
contain ``../`` traversal sequences, absolute paths, or symlink targets
that escape the intended base directory.

The rule uses the bounded intra-procedural taint helper
(``_security_taint_helper.py``) per ADR-017. A finding fires when the
path argument of a known file-API sink is tainted by a recognised request
source in the same function.

Recognised sinks (file gated to web-framework imports):

- ``open(<path>, ...)`` - first argument.
- ``os.remove(<path>)``, ``os.unlink(<path>)`` - first argument.
- ``shutil.copyfile/copy/copy2/move/rename(<src>, ...)`` - source argument.
- ``pathlib.Path(<path>).read_text/read_bytes/write_text/write_bytes/open(...)``
  - chained shape; the rule inspects the parts passed to ``Path(...)`` or joined with ``/``.

Recognised sanitisers (their return values are treated as untainted):

- ``secure_filename`` (Werkzeug) - strips ``..``, absolute prefixes, and
  separators.
- ``os.path.basename`` - strips any directory component.
- ``.name`` of a file from Django's ``request.FILES`` - Django keeps only its last component.

The assigned-then-called form (``p = Path(tainted); p.read_text()``)
requires Path-aware identifier propagation and is out of scope for v1.
"""

import ast

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import walk_nodes
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule
from gruffpy.rule.security._security_metadata import finding_security_metadata
from gruffpy.rule.security._security_node_helper import call_target_name, frameworks_in_use
from gruffpy.rule.security._security_taint_helper import TaintAnalyser

_FRAMEWORK_GATE: frozenset[str] = frozenset({"flask", "django", "fastapi"})
_SHUTIL_SOURCE_LEAVES: frozenset[str] = frozenset({"copyfile", "copy", "copy2", "move", "rename"})
_OS_REMOVE_LEAVES: frozenset[str] = frozenset({"remove", "unlink"})
_PATH_READ_WRITE_LEAVES: frozenset[str] = frozenset({"read_text", "read_bytes", "write_text", "write_bytes", "open"})
_PATH_CONSTRUCTORS: frozenset[str] = frozenset({"Path", "PurePath", "PosixPath", "PurePosixPath"})
_PATH_TRAVERSAL_SANITISERS: frozenset[str] = frozenset({"secure_filename", "basename"})
_SOURCE_NEEDLES: tuple[str, ...] = (
    "open",
    "Path",
    "shutil",
    "read_text",
    "write_text",
    "read_bytes",
    "write_bytes",
    "remove",
    "unlink",
    "copyfile",
    "move",
    "rename",
)
_REMEDIATION = (
    "Run user-controlled paths through `werkzeug.utils.secure_filename()` "
    "or `os.path.basename()` to strip traversal sequences. For absolute "
    "lookups, resolve with `os.path.realpath()` and verify the result is "
    "under an expected base directory before opening."
)


class PathTraversalRule(Rule):
    """Detect filesystem sinks whose path argument is tainted."""

    ID = "security.path-traversal"

    def definition(self) -> RuleDefinition:
        """Describe the path-traversal rule as a high-confidence ERROR.

        Request-tainted paths at supported file sinks can escape the intended directory and expose or modify files.

        Returns:
            Definition for the path-traversal rule under the security
            pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Path traversal",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag file-API sinks reached by tainted path arguments.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            Matched tainted-path findings, or an empty list if parsing, a supported framework import or matching calls are absent.
        """
        if unit.tree is None or not any(needle in unit.source for needle in _SOURCE_NEEDLES):
            return []
        frameworks = frameworks_in_use(unit.tree) & _FRAMEWORK_GATE
        if not frameworks:
            return []
        analyser = TaintAnalyser(_PATH_TRAVERSAL_SANITISERS, has_clean_upload_names="django" in frameworks, dots_leave_folder=True)
        taint_map = analyser.analyse_tree(unit.tree)
        definition = self.definition()
        findings: list[Finding] = []
        for node in walk_nodes(unit.tree):
            if not isinstance(node, ast.Call):
                continue
            if not any(taint_map.is_tainted(part) for part in _path_sink_parts(node)):
                continue
            findings.append(_build_finding(definition, unit, node))
        return findings


def _path_sink_parts(call: ast.Call) -> list[ast.expr]:
    """Select the path expressions to query in the taint map for a supported file call.

    Args:
        call: Call expression to inspect for a supported direct or chained sink shape.

    Returns:
        The first argument of a direct file call, or every part of a chained path.
        Empty when the target shape or the argument is absent.
    """
    root, _, leaf = (call_target_name(call) or "").partition(".")
    if root == "open" and not leaf or root == "os" and leaf in _OS_REMOVE_LEAVES or root == "shutil" and leaf in _SHUTIL_SOURCE_LEAVES:
        return call.args[:1]
    match call.func:
        case ast.Attribute(value=ast.BinOp(op=ast.Div()) as joined, attr=method) if method in _PATH_READ_WRITE_LEAVES:
            return [joined]
        case ast.Attribute(value=ast.Call(args=parts) as built, attr=method) if method in _PATH_READ_WRITE_LEAVES:
            return parts if (call_target_name(built) or "").split(".")[-1] in _PATH_CONSTRUCTORS else []
    return []


def _build_finding(
    definition: RuleDefinition,
    unit: AnalysisUnit,
    call: ast.Call,
) -> Finding:
    """Build the finding for a file call whose selected path expression is tainted.

    Args:
        definition: Rule metadata supplying identity and classification.
        unit: Source unit supplying the displayed file path.
        call: Matched sink call supplying the target spelling and source range.

    Returns:
        A finding with path-traversal remediation and filesystem-sink metadata. A target without a dotted name appears as ?.
    """
    target = call_target_name(call) or "?"
    return Finding(
        rule_id=definition.id,
        message=(f"`{target}(...)` reads/writes a user-controlled path - path traversal risk."),
        file_path=unit.file.display_path,
        line=call.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=call.end_lineno,
        remediation=_REMEDIATION,
        secondary_pillars=definition.secondary_pillars,
        metadata={
            "target": target,
            **finding_security_metadata(
                definition.id,
                source_label="user-controlled-path",
                sink_label="filesystem",
            ),
        },
    )
