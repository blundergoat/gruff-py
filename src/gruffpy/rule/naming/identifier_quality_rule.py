"""Guide users away from identifiers that still read like draft placeholders.

The scan matches exact first tokens such as ``temp`` and ``foo``, plus numbered
forms such as ``result1``. Legitimate domain words such as ``todo`` stay outside
the rule because a name alone cannot prove unfinished work. Test files are
skipped, as in the other naming rules.
"""

import ast

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import nodes_of_type
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.docs._helpers import is_test_file
from gruffpy.rule.naming._identifier_tokenizer import lower_tokens
from gruffpy.rule.rule import Rule
from gruffpy.rule.size._lines import owning_scope

_PLACEHOLDER_TOKENS: frozenset[str] = frozenset({"temp", "foo", "bar", "baz", "qux", "thing", "stuff"})
# On its own, ``bar`` is a progress bar or a scroll bar. Beside one of these it is filler.
_FILLER_COMPANIONS: frozenset[str] = frozenset({"foo", "baz", "qux"})
_NUMBERED_BASES: frozenset[str] = frozenset({"result", "data", "value", "item", "var"})


class IdentifierQualityRule(Rule):
    """Report identifiers that obscure the value or role a user will review.

    Normal scans use token boundaries so domain vocabulary remains available.
    Users act on each result by choosing a name that explains the concrete role.
    """

    ID = "naming.identifier-quality"

    def definition(self) -> RuleDefinition:
        """Describe the low-confidence warning shown in rule listings.

        Returns:
            Definition for the identifier-quality rule under the naming pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Identifier quality",
            pillar=Pillar.NAMING,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.LOW,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Return draft-placeholder findings visible in the user's scan.

        Args:
            unit: Parsed user file; a missing tree means no identifiers can be reviewed.
            context: Active scan context, unused because this rule has no user options.

        Returns:
            One finding per matched name in each function, class or module body. Empty for no matches, no parsed tree, or a test file.
        """
        # Tests use names such as ``foo`` as sample input, where the name carries no meaning.
        if unit.tree is None or is_test_file(unit.file.display_path):
            return []
        definition = self.definition()
        first_lines: dict[tuple[str, ast.AST | None], int] = {}

        for candidate_node in nodes_of_type(unit.tree, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Assign, ast.AnnAssign)):
            for identifier_name, identifier_line in _identifiers_in(candidate_node):
                if _placeholder_pattern(identifier_name) is None:
                    continue
                # One rename fixes every assignment to a name in its scope. Parameters belong to the function that declares them.
                scope = candidate_node if isinstance(candidate_node, ast.FunctionDef | ast.AsyncFunctionDef) else owning_scope(candidate_node)
                key = (identifier_name, scope)
                first_lines[key] = min(identifier_line, first_lines.get(key, identifier_line))
        first_words = {name: lower_tokens(name)[0] for name, _ in first_lines}
        if not _FILLER_COMPANIONS.intersection(first_words.values()):
            first_lines = {key: line for key, line in first_lines.items() if first_words[key[0]] != "bar"}
        return [
            _finding_for_identifier(definition, unit.file.display_path, name, line, reason)
            for (name, _), line in first_lines.items()
            if (reason := _placeholder_pattern(name)) is not None
        ]


def _finding_for_identifier(
    definition: RuleDefinition,
    file_path: str,
    identifier_name: str,
    identifier_line: int,
    placeholder_reason: str,
) -> Finding:
    """Build the warning and rename guidance shown to a scan user.

    Args:
        definition: Stable rule policy used by reporters.
        file_path: User-visible path; empty means the source has no display path.
        identifier_name: Name shown in the result; empty names never reach here.
        identifier_line: One-based source line shown to the user.
        placeholder_reason: Token evidence explaining why the name was flagged.

    Returns:
        Finding containing the placeholder warning, rename guidance, source location and token evidence.
    """
    return Finding(
        rule_id=definition.id,
        message=f"Identifier {identifier_name!r} is a placeholder ({placeholder_reason}).",
        file_path=file_path,
        line=identifier_line,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=identifier_line,
        symbol=identifier_name,
        remediation="Rename to something descriptive of the value or role.",
        secondary_pillars=definition.secondary_pillars,
        metadata={"identifier": identifier_name, "pattern": placeholder_reason},
    )


def _placeholder_pattern(identifier_name: str) -> str | None:
    """Return token evidence when a user's identifier reads like a draft name.

    Args:
        identifier_name: Declaration name; empty text has no placeholder evidence.

    Returns:
        User-facing reason, or None when the name should stay out of results.
    """
    # Names that begin and end with double underscores are exempt, including user-defined names.
    if identifier_name.startswith("__") and identifier_name.endswith("__"):
        return None
    identifier_tokens = lower_tokens(identifier_name)
    # An empty tokenizer result gives the rule no placeholder word to explain.
    if not identifier_tokens:
        return None
    # Match complete first tokens so longer words such as temporary are not treated as temp.
    if _has_placeholder_prefix(identifier_tokens):
        return f"placeholder token {identifier_tokens[0]!r}"
    # Numbered families cover user-visible drafts such as result1 and data42.
    if _is_numbered_placeholder(identifier_tokens):
        return f"numbered placeholder {identifier_tokens[0]!r}+{identifier_tokens[1]!r}"
    return None


def _has_placeholder_prefix(identifier_tokens: list[str]) -> bool:
    """Return whether the first user-visible token is reserved for draft names.

    Args:
        identifier_tokens: Nonempty lowercase tokens from one declaration.

    Returns:
        True when the name begins with a reviewed placeholder token.
    """
    # ``temp_directory`` says what it holds. Only ``temp`` alone or with a number is a draft name.
    if identifier_tokens[0] == "temp":
        return all(token.isdigit() for token in identifier_tokens[1:])
    return identifier_tokens[0] in _PLACEHOLDER_TOKENS


def _is_numbered_placeholder(identifier_tokens: list[str]) -> bool:
    """Return whether a user's name starts with a numbered draft family.

    Args:
        identifier_tokens: Lowercase tokens; empty/single-token names return false.

    Returns:
        True when the first token names a numbered placeholder family and the second token contains only digits.
    """
    # ``x1`` is not one: it is a coordinate, as ``x509`` is a standard.
    return len(identifier_tokens) >= 2 and identifier_tokens[0] in _NUMBERED_BASES and identifier_tokens[1].isdigit()


def _identifiers_in(candidate_node: ast.AST) -> list[tuple[str, int]]:
    """Collect candidate names from one parsed declaration or assignment for placeholder checks.

    Args:
        candidate_node: Parsed node; unrelated nodes return an empty list.

    Returns:
        Candidate name and source line pairs, or an empty list when the node supplies no supported names.
    """
    if isinstance(candidate_node, ast.FunctionDef | ast.AsyncFunctionDef):
        return [
            (candidate_node.name, candidate_node.lineno),
            *_argument_identifiers(candidate_node.args),
        ]
    if isinstance(candidate_node, ast.ClassDef):
        return [(candidate_node.name, candidate_node.lineno)]
    if isinstance(candidate_node, ast.Assign):
        return _assignment_identifiers(candidate_node.targets)
    if isinstance(candidate_node, ast.AnnAssign):
        return _target_identifiers(candidate_node.target)
    return []


def _argument_identifiers(arguments: ast.arguments) -> list[tuple[str, int]]:
    """Collect positional and keyword-only parameter names for placeholder checks, excluding variadic parameters.

    Args:
        arguments: Parsed signature. Empty signatures and those with only variadic parameters yield no names.

    Returns:
        Parameter/line pairs in declaration order.
    """
    user_parameters = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]
    return [(parameter.arg, parameter.lineno) for parameter in user_parameters]


def _assignment_identifiers(assignment_targets: list[ast.expr]) -> list[tuple[str, int]]:
    """Collect user-visible names from every target in one assignment.

    Args:
        assignment_targets: Parsed targets; an empty list contributes no names.

    Returns:
        Flattened identifier/line pairs from simple and unpacked targets.
    """
    user_identifiers: list[tuple[str, int]] = []
    # Chained assignments let users bind more than one reviewed name at a line.
    for assignment_target in assignment_targets:
        user_identifiers.extend(_target_identifiers(assignment_target))
    return user_identifiers


def _target_identifiers(assignment_target: ast.expr) -> list[tuple[str, int]]:
    """Return simple names a user can rename in one assignment target.

    Args:
        assignment_target: Parsed target; attributes/subscripts return no names.

    Returns:
        Renameable identifier/line pairs for direct names and immediate tuple or list members; empty when no such names exist.
    """
    if isinstance(assignment_target, ast.Name):
        return [(assignment_target.id, assignment_target.lineno)]
    if isinstance(assignment_target, ast.Tuple | ast.List):
        return [(element.id, element.lineno) for element in assignment_target.elts if isinstance(element, ast.Name)]
    return []
