"""``security.unsafe-pickle`` - pickle-family deserialisation of request data.

``pickle.loads(user_input)`` is the canonical RCE vector. The rule fires when the
first argument carries web request data in the same function, as ADR-017's
taint helper tracks it, including request cookies, uploaded files and base64
decoding of request text. Loads of caches, files on disk, sockets and library
arguments stay quiet, because the function alone cannot show who wrote those bytes.

Also covers the same shape across the pickle-compatible deserialiser family:
``cPickle`` (legacy), ``pickle.Unpickler(file)``, ``dill``, ``cloudpickle``,
``joblib.load``, ``pandas.read_pickle``, ``marshal.loads``/``load`` (bytecode
deserialisation - accepts attacker-built code objects), ``shelve.open`` (a thin
pickle wrapper over DBM), and ``jsonpickle.decode`` (reconstructs arbitrary
classes from JSON).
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
from gruffpy.rule.security._security_node_helper import calls_to, scopes_with_imports
from gruffpy.rule.security._security_taint_helper import TaintAnalyser

_UNSAFE_LOAD_TARGETS: frozenset[str] = frozenset(
    {
        "pickle.loads",
        "pickle.load",
        "cPickle.loads",
        "cPickle.load",
        "dill.loads",
        "dill.load",
        "cloudpickle.loads",
        "cloudpickle.load",
        "joblib.load",
        "pandas.read_pickle",
        "marshal.loads",
        "marshal.load",
        "shelve.open",
        "jsonpickle.decode",
        "pickle.Unpickler",
        "cPickle.Unpickler",
        "dill.Unpickler",
    }
)
_SOURCE_NEEDLES: tuple[str, ...] = (
    "pickle",
    "cPickle",
    "dill",
    "marshal",
    "shelve",
    "joblib",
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
        """Flag deserialization calls and pickle-family Unpickler constructors whose first positional argument carries request data.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per matched call; empty when none match or the unit has no parsed tree.
        """
        if unit.tree is None or not any(needle in unit.source for needle in _SOURCE_NEEDLES):
            return []
        definition = self.definition()
        taint = TaintAnalyser(sanitisers=frozenset()).analyse_tree(unit.tree)
        findings: list[Finding] = []
        for _, nodes, aliases in scopes_with_imports(unit.tree):
            for call, target in calls_to(_UNSAFE_LOAD_TARGETS, nodes, aliases):
                if call.args and taint.is_tainted(call.args[0]):
                    label = f"{target}.load" if target.endswith(".Unpickler") else target
                    findings.append(_build_finding(definition, unit, call, label))
        return findings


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
