"""``security.unsafe-pickle`` - pickle-family deserialisation of request data.

``pickle.loads(user_input)`` is the canonical RCE vector. The rule fires when the
first argument carries web request data in the same function, as ADR-017's
taint helper tracks it, including request cookies, uploaded files and base64
decoding of request text. Loads of caches, files on disk, sockets and library
arguments stay quiet, because the function alone cannot show who wrote those bytes.

Also covers the same shape across the pickle-compatible deserialiser family:
``cPickle`` (legacy), ``pickle.Unpickler(file).load()``, ``dill.loads``/``load``,
``marshal.loads``/``load`` (bytecode deserialisation - accepts attacker-built
code objects), ``shelve.open`` (a thin pickle wrapper over DBM), and
``jsonpickle.decode`` (reconstructs arbitrary classes from JSON).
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
from gruffpy.rule.security._security_node_helper import call_target_name
from gruffpy.rule.security._security_taint_helper import TaintAnalyser, TaintMap

_UNSAFE_LOAD_TARGETS: frozenset[str] = frozenset(
    {
        "pickle.loads",
        "pickle.load",
        "cPickle.loads",
        "cPickle.load",
        "dill.loads",
        "dill.load",
        "marshal.loads",
        "marshal.load",
        "shelve.open",
        "jsonpickle.decode",
    }
)
_SOURCE_NEEDLES: tuple[str, ...] = (
    "pickle",
    "cPickle",
    "dill",
    "marshal",
    "shelve",
    "jsonpickle",
    "Unpickler",
)


class UnsafePickleRule(Rule):
    """Detect `pickle.load`/`loads` (and `cPickle`/`dill` equivalents) on request data."""

    ID = "security.unsafe-pickle"

    def definition(self) -> RuleDefinition:
        """Describe the unsafe-pickle rule as a high-confidence ERROR.

        Pickle deserialization of untrusted input can execute code; loads has no safe mode for that input.

        Returns:
            Definition for the unsafe-pickle rule under the security pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Unsafe pickle deserialisation",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.ERROR,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag configured deserialization calls and directly chained pickle-family Unpickler loads that receive request data.

        A direct call reports when its first positional argument is tainted; a chained load reports when the Unpickler's is.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per matched direct or chained call; empty when none match or the unit has no parsed tree.
        """
        if unit.tree is None or not any(needle in unit.source for needle in _SOURCE_NEEDLES):
            return []
        definition = self.definition()
        taint = TaintAnalyser(sanitisers=frozenset()).analyse_tree(unit.tree)
        findings: list[Finding] = []
        for node in walk_nodes(unit.tree):
            if not isinstance(node, ast.Call):
                continue
            target = call_target_name(node)
            label = _unsafe_pickle_label(node, target, taint)
            if label is None:
                continue
            findings.append(_build_finding(definition, unit, node, label))
        return findings


def _unsafe_pickle_label(call: ast.Call, target: str | None, taint: TaintMap) -> str | None:
    """Select a configured deserialization target or a chained Unpickler load label that receives request data.

    Args:
        call: Call supplying the first argument and possible chained receiver.
        target: Bare or dotted call-target spelling, or None when the target cannot be resolved syntactically.
        taint: Request-data map for the call's module.

    Returns:
        The configured target or chained label when request data reaches it; None otherwise.
    """
    if target is not None and target in _UNSAFE_LOAD_TARGETS:
        return target if _first_arg_is_tainted(call, taint) else None
    return _unpickler_load_label(call, taint)


def _first_arg_is_tainted(call: ast.Call, taint: TaintMap) -> bool:
    """Check whether request data reaches the call's first positional argument.

    Args:
        call: Call whose first positional argument is inspected.
        taint: Request-data map for the call's module.

    Returns:
        True when the argument was marked tainted; False if it is absent or untainted.
    """
    return bool(call.args) and taint.is_tainted(call.args[0])


def _unpickler_load_label(call: ast.Call, taint: TaintMap) -> str | None:
    """Return ``pickle.Unpickler.load`` (or cPickle/dill variant) for the chained pattern on request data.

    Args:
        call: Call to inspect for load on a directly called pickle-family Unpickler constructor.
        taint: Request-data map for the call's module.

    Returns:
        The recognized constructor target followed by .load, or None when the chained shape does not match or its file is not request data.
    """
    callee = call.func
    if not isinstance(callee, ast.Attribute) or callee.attr != "load":
        return None
    receiver = callee.value
    if not isinstance(receiver, ast.Call):
        return None
    receiver_target = call_target_name(receiver)
    if receiver_target not in {
        "pickle.Unpickler",
        "cPickle.Unpickler",
        "dill.Unpickler",
    }:
        return None
    if not _first_arg_is_tainted(receiver, taint):
        return None
    return f"{receiver_target}.load"


def _build_finding(
    definition: RuleDefinition,
    unit: AnalysisUnit,
    call: ast.Call,
    target: str,
) -> Finding:
    """Build the finding for a matched pickle-family deserialization call.

    Args:
        definition: Rule metadata supplying identity and classification.
        unit: Source unit supplying the displayed file path.
        call: Matched call supplying the source range.
        target: Recognized target or chained label to include in the message and metadata.

    Returns:
        A finding with deserialization remediation and the supplied target label.
    """
    return Finding(
        rule_id=definition.id,
        message=(f"`{target}(...)` deserialises a non-literal input - pickle-family deserialisation is a known RCE vector."),
        file_path=unit.file.display_path,
        line=call.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=call.end_lineno,
        remediation=(
            "Use a structured format (JSON, msgpack with strict schema, protobuf) for untrusted data. Reserve pickle for trusted internal IPC."
        ),
        secondary_pillars=definition.secondary_pillars,
        metadata={"target": target},
    )
