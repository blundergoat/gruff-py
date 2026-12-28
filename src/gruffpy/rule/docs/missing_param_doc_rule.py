"""``docs.missing-param-doc`` - documented function with an undocumented parameter.

Fires once per documented public function whose docstring has no matching
``@param`` / ``Args:`` / ``Parameters`` entry for one or more signature
parameters, and names every such parameter. Skips ``self`` / ``cls``,
``_``-prefixed params, dunder methods, and functions without docstrings.

The ``everyCallable`` option, on by default, brings underscore-private
functions and methods into scope and stops an entry with no description from
counting as documentation.
"""

import ast
import inspect
import re
from dataclasses import dataclass

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import walk_nodes
from gruffpy.rule._python_dynamism import is_overload_stub
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.docs._docstring_parser import DocstringField, DocstringStyle, extract_docstring, parse_docstring
from gruffpy.rule.docs._helpers import (
    EVERY_CALLABLE_OPTION,
    annotated_doc_parameters,
    every_callable_enabled,
    is_in_documentation_scope,
    is_property_setter_or_deleter,
    quoted_names,
    signature_param_names,
)
from gruffpy.rule.rule import Rule
from gruffpy.rule.size._lines import parent_chain, qualified_symbol

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef

# What ends the name in a listed entry: a dash, or a colon that does not open a literal block with ``::``.
_ENTRY_SEPARATOR = re.compile(r":(?!:)|\s--?\s|\s?[\u2013\u2014]")
# A type in brackets after a name, cut short when the type itself holds a colon. The space rules out a call such as ``path('<path:path>')``.
_ENTRY_TYPE = re.compile(r"\s\([^()]*\)?$")
# Entries below these headings name results, errors or sample code, not parameters.
_OTHER_SECTION = re.compile(r"(?:Returns?|Yields?|Raises|Examples?|Usage)\s*:?", re.IGNORECASE)
_HEADING = re.compile(r"[A-Z]\w*(?: \w+)?\s*:?")


@dataclass(frozen=True, slots=True)
class _ParamDocCandidate:
    """Function whose docstring is missing one or more parameter entries."""

    node: FunctionNode
    symbol: str
    missing: list[str]
    style: DocstringStyle


class MissingParamDocRule(Rule):
    """Detect documented functions with missing parameter documentation."""

    ID = "docs.missing-param-doc"

    def definition(self) -> RuleDefinition:
        """Return the rule metadata used by the registry and reporters.

        Returns:
            Definition for the missing parameter documentation rule.
        """
        return RuleDefinition(
            id=self.ID,
            name="Missing parameter documentation",
            description=(
                "Flags a public function whose docstring has no entry for one or more parameters, naming each one; "
                "with `everyCallable`, also underscore-private functions and methods, and an entry with no "
                "description does not count. "
                'A parameter described in the signature, as in `Annotated[..., Doc("...")]`, needs no entry.'
            ),
            pillar=Pillar.DOCUMENTATION,
            tier=RuleTier.V01,
            default_severity=Severity.ADVISORY,
            confidence=Confidence.MEDIUM,
            default_options={EVERY_CALLABLE_OPTION: True},
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Analyze a Python module for undocumented function parameters.

        Args:
            unit: Parsed source file to inspect.
            context: Rule context whose everyCallable option includes private names and requires nonblank parameter descriptions.

        Returns:
            One finding per documented in-scope function missing parameter entries; empty for an absent tree or no candidates.
        """
        if unit.tree is None:
            return []
        definition = self.definition()
        every_callable = every_callable_enabled(context, definition)
        return [_missing_param_finding(unit, definition, candidate) for candidate in _param_doc_candidates(unit.tree, every_callable=every_callable)]


def _param_doc_candidates(tree: ast.AST, *, every_callable: bool) -> list[_ParamDocCandidate]:
    """Walk the tree and collect the candidate _param_doc_candidate builds for each function or async function definition.

    The walk uses ast.walk, so nested functions and methods are checked too, and candidates come back in that walk order.

    Args:
        tree: Parsed module tree to walk.
        every_callable: Whether the everyCallable option is on; passed to _param_doc_candidate for each function.

    Returns:
        One candidate per function that _param_doc_candidate reports as missing parameter entries; empty when it reports none.
    """
    candidates: list[_ParamDocCandidate] = []
    for node in walk_nodes(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        candidate = _param_doc_candidate(node, every_callable=every_callable)
        if candidate is not None:
            candidates.append(candidate)
    return candidates


def _param_doc_candidate(node: FunctionNode, *, every_callable: bool) -> _ParamDocCandidate | None:
    """Build a candidate listing required parameters missing from a parseable function docstring.

    Exempt functions are skipped, underscore-prefixed parameters are not required, and every_callable requires nonblank entry descriptions.

    Args:
        node: Function definition to check.
        every_callable: Whether everyCallable includes private function names and requires nonblank descriptions for parameter entries.

    Returns:
        Candidate with the node, qualified symbol, missing names in signature_param_names order and detected style.
        None when the function is exempt, has no parseable docstring, or every required parameter has a qualifying entry.
    """
    if _should_skip_param_doc_check(node, every_callable=every_callable):
        return None
    text = extract_docstring(node)
    if text is None:
        return None
    parsed = parse_docstring(text)
    if parsed is None:
        return None

    documented = {param.name.lstrip("*") for param in parsed.params if param.name and (not every_callable or _has_description(param))}
    documented |= annotated_doc_parameters(node) | _listed_parameters(text, parsed.style)
    missing = [param for param in signature_param_names(node) if not param.startswith("_") and param not in documented]
    if not missing:
        return None
    return _ParamDocCandidate(
        node=node,
        symbol=qualified_symbol(node, parent_chain(node)),
        missing=missing,
        style=parsed.style,
    )


def _listed_parameters(docstring: str, style: DocstringStyle) -> set[str]:
    """Read the described entries that docstring_parser leaves in the prose.

    It drops a whole ``Args:`` section over one malformed line, and does not know the ``name -- text`` form from PEP 257.

    Args:
        docstring: Raw docstring text.
        style: Detected style. In a NumPy section the text after an entry's colon is its type, so only indented text describes it.

    Returns:
        Names from lines such as ``* name: text``, ``name (int) - text`` or ``:param str name - text``, and names with indented text below them.
    """
    listed: set[str] = set()
    lines = [line for line in inspect.cleandoc(docstring).splitlines() if line.strip()]
    is_elsewhere = False
    for line, following in zip(lines, [*lines[1:], ""], strict=True):
        entry = line.lstrip()
        if entry == line and _HEADING.fullmatch(line) and following[:1] in (" ", "-"):
            is_elsewhere = _OTHER_SECTION.fullmatch(line) is not None
        elif entry == line and style is not DocstringStyle.NUMPY:
            is_elsewhere = False
        if is_elsewhere:
            continue
        body = re.sub(r"^(?:[*+\-\u2022]\s+|[:@]param\s+)", "", entry)
        is_marked = body != entry
        label, *description = _ENTRY_SEPARATOR.split(body, maxsplit=1)
        words = " ".join(description).split()
        label = _ENTRY_TYPE.sub("", label.rstrip())
        # A field can also open with its type, as in ``:param str name``.
        names = label.split()[-1:] if entry.startswith((":param", "@param")) else re.split(r"[,/]", label)
        names = [name.strip(" `*") for name in names]
        # Without a marker, one word after the name reads as code, as in ``name: str`` or ``a - b``.
        is_described = bool(words) if is_marked else len(words) > 1 and style is not DocstringStyle.NUMPY
        is_followed = len(following) - len(following.lstrip()) > len(line) - len(entry)
        if (is_described or is_followed) and all(map(str.isidentifier, names)):
            listed.update(names)
    return listed


def _should_skip_param_doc_check(node: FunctionNode, *, every_callable: bool) -> bool:
    """Report whether a function is out of name scope, an overload stub, or a property setter or deleter.

    Name scope comes from is_in_documentation_scope, which leaves dunder names out and admits underscore-private names only when every_callable is on.

    Args:
        node: Function definition to test.
        every_callable: Whether the everyCallable option is on; it brings underscore-private function names into scope.

    Returns:
        True when the rule must not check the function's parameter entries.
    """
    return not is_in_documentation_scope(node.name, every_callable=every_callable) or is_overload_stub(node) or is_property_setter_or_deleter(node)


def _has_description(field: DocstringField) -> bool:
    """Return whether a docstring entry says something about its parameter.

    Args:
        field: Parameter entry parsed from the docstring.

    Returns:
        True when the entry's description contains non-whitespace text; False when the description is missing or blank.
    """
    return bool(field.description and field.description.strip())


def _missing_param_finding(
    unit: AnalysisUnit,
    definition: RuleDefinition,
    candidate: _ParamDocCandidate,
) -> Finding:
    """Build the finding that names every missing parameter of one candidate function.

    The message asks for a docstring entry describing parameter when one name is missing, or docstring entries describing parameters when several are,
    followed by the names joined with quoted_names. The metadata records the missing names under parameters and the docstring style value under style.

    Args:
        unit: Analysed file whose display path locates the finding.
        definition: Rule metadata that supplies the rule ID, default severity, pillar, tier, confidence and secondary pillars.
        candidate: Function with missing parameter entries, carrying its node, qualified symbol, missing names and docstring style.

    Returns:
        Finding spanning the function from its def line to its last line, with the candidate's symbol, a fixed remediation and the parameters and
        style metadata.
    """
    entries = "a docstring entry describing parameter" if len(candidate.missing) == 1 else "docstring entries describing parameters"
    return Finding(
        rule_id=definition.id,
        message=f"Function {candidate.symbol!r} needs {entries} {quoted_names(candidate.missing)}.",
        file_path=unit.file.display_path,
        line=candidate.node.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=candidate.node.end_lineno,
        symbol=candidate.symbol,
        remediation=(
            "Explain what each listed input controls. For a mapping, say what the keys and values represent. "
            "Use Google `Args:`, NumPy `Parameters`, Sphinx `:param name:` or a list of named inputs."
        ),
        secondary_pillars=definition.secondary_pillars,
        metadata={"parameters": candidate.missing, "style": candidate.style.value},
    )
