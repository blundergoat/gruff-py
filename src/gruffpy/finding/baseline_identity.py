"""The one line-free identity a baseline stores for a finding, ratified for the family in ``contracts/core/finding-identity.v1.json``.

When a user runs ``gruff-py analyse --generate-baseline``, every ordinary finding is named by this identity and nothing positional.
On the next ``analyse --baseline PATH``, a finding that moved lines still matches when its declaration keeps its ordinal.

Three decisions live here:

- a symbol-bearing finding is named by its symbol plus a declaration ordinal, so two same-named functions in one file stay apart;
- a finding naming no symbol falls back to its message with measured values normalised, so a file that grows keeps its review;
- a sensitive finding receives no identity at all, because a stored identity is what would let a review hide a secret.
"""

from __future__ import annotations

import ast
import hashlib
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.parser.node_index import SCOPE_TYPES, child_nodes, nodes_of_type

TOOL_LANGUAGE = "py"
"""Token gruff-py contributes to every identity, so the same rule on the same path never collides with another port's finding."""

_ORDINAL_SEPARATOR = "#"
"""Joins a symbol to its declaration ordinal; a symbol containing it could forge another symbol's ordinal, so it gets no identity."""

_LAMBDA_POSITION = re.compile(r"<lambda:[0-9]+>")

_MEASURED_VALUE_PATTERN = re.compile(r"[0-9]+(?:[.,][0-9]+)*")
"""Every number a message can state: a length, a count, a percentage, or a version, including groups such as 1,234 or 12.5."""

_MEASURED_VALUE_PLACEHOLDER = "#"
"""What every measured value becomes in a subject, so a file that grew from 1010 to 1200 lines keeps the identity the user reviewed."""

_SENSITIVE_RULE_PREFIX = "sensitive-data."
"""Rule-id prefix that marks a secret; it is checked alongside the pillar so a mis-tagged rule still cannot be baselined."""


class BaselineIdentityError(ValueError):
    """Raised when a finding cannot be given a durable name.

    Callers surface this as a baseline diagnostic: a run that cannot name a finding must say so rather than
    silently store an ambiguous identity that would suppress the wrong occurrence later.
    """


@dataclass(frozen=True, slots=True)
class DeclarationSpan:
    """Record which source lines belong to a class, function or lambda.

    Baseline matching uses the spans to associate decorator and body findings with the same declaration.
    The name, including enclosing scopes when known, keeps unrelated declarations apart.

    Attributes:
        start: 1-based line the declaration begins on; this is the position an ordinal ranks.
        end: 1-based last line of the declaration body, so a finding inside it resolves to the same position.
        name: Short declaration name, with a shared marker for lambdas.
        qualified_name: Dotted declaration name when its enclosing scopes are known.
        is_function: Whether this is a named function, which ranks before classes and variables with its name.
    """

    start: int
    end: int
    name: str
    qualified_name: str = ""
    is_function: bool = False


@dataclass(frozen=True, slots=True)
class FindingIdentity:
    """Carry the durable name used to recognise a reviewed finding in a later scan.

    The report can show the subject so a reviewer can recognise the original finding.
    The matcher uses the declaration key to detect identities shared by unrelated declarations.

    Attributes:
        identity: 16 lowercase hex characters; the only field baseline matching reads.
        subject: Readable subject the identity hashed, stored so a reviewer can see what was reviewed.
        declaration_key: Equal for two findings on one declaration; different keys under one identity are a collision.
        declaration_count: How many functions and classes have this name. In v3 a variable could take one of their numbers.
        has_moved_ordinal: Whether a v3 baseline would have numbered this finding differently.
    """

    identity: str
    subject: str
    declaration_key: str
    declaration_count: int = 0
    has_moved_ordinal: bool = False


@dataclass(frozen=True, slots=True)
class _SymbolRank:
    """Hold where one finding's declaration ranks among those with its name.

    Attributes:
        ordinal: 1-based rank, or 0 for a finding that needs none.
        declaration_count: How many functions and classes have this name.
        has_moved: Whether the v3 order gives another rank.
    """

    ordinal: int = 0
    declaration_count: int = 0
    has_moved: bool = False


def is_baseline_eligible(finding: Finding) -> bool:
    """Check whether a finding passes the sensitive-data requirement for a baseline identity.

    A baseline cannot suppress a sensitive finding; separate exclusion and failure-threshold policies still apply.

    Args:
        finding: Any finding from the current scan.

    Returns:
        True if the pillar is non-sensitive and the rule ID lacks the "sensitive-data." prefix.
        Baselines count sensitive findings without storing them.
    """
    return finding.pillar is not Pillar.SENSITIVE_DATA and not finding.rule_id.startswith(_SENSITIVE_RULE_PREFIX)


def has_baseline_identity(finding: Finding) -> bool:
    """Check whether a finding is allowed to proceed to baseline subject construction.

    A sensitive finding never is, and neither is one whose symbol carries the ordinal separator, which could pose as
    another symbol's ordinal. Such a finding cannot be stored in or matched against a baseline.

    Args:
        finding: Any finding from the current scan.

    Returns:
        True when the finding is eligible and its symbol, if any, is free of the ordinal separator.
    """
    return is_baseline_eligible(finding) and _ORDINAL_SEPARATOR not in (finding.symbol or "")


def normalise_measured_values(message: str) -> str:
    """Mask numbers in a finding message so a measurement can change without changing its baseline subject.

    A message such as File has 1010 lines (limit 1000) becomes File has # lines (limit #).

    Args:
        message: Finding message as the rule emitted it; it may state a length, count, percentage, or version.

    Returns:
        The message with each ASCII digit sequence, including groups joined by a dot or comma, replaced by #. Text with no match stays unchanged.
    """
    return _MEASURED_VALUE_PATTERN.sub(_MEASURED_VALUE_PLACEHOLDER, message)


def baseline_subject(finding: Finding, ordinal: int) -> str:
    """Build the label a baseline uses to recognise a finding on future scans.
    Use a declaration ordinal for a symbol or a normalized message for a finding that has no symbol.

    Args:
        finding: Finding to name; a symbol-bearing finding needs the ordinal ranked for it.
        ordinal: 1-based declaration ordinal among same-named symbols in the file; ignored for a symbol-less finding.

    Returns:
        The subject the identity hashes.

    Raises:
        BaselineIdentityError: When the symbol contains the ordinal separator, the ordinal for a symbol-bearing finding is below 1, or
            a symbol-less finding also has an empty message and so has nothing left to be named by.
    """
    symbol = finding.symbol
    # A symbol-less finding uses its message as the subject. Changes limited to the measured numbers can keep the same subject.
    if not symbol:
        # A finding without either label cannot be matched safely against reviewed debt.
        if not finding.message:
            raise BaselineIdentityError(f"Finding {finding.rule_id} in {finding.file_path} names neither a symbol nor a message.")
        return normalise_measured_values(finding.message)

    label = f'Finding {finding.rule_id} in {finding.file_path} has symbol "{symbol}"'
    # Reserve the separator so a symbol-bearing subject has one boundary between the symbol and its ordinal.
    if _ORDINAL_SEPARATOR in symbol:
        raise BaselineIdentityError(f'{label} containing "{_ORDINAL_SEPARATOR}".')
    # Defaulting an invalid ordinal to 1 could give this finding the identity of another declaration with the same symbol.
    if ordinal < 1:
        raise BaselineIdentityError(f"{label} without a declaration ordinal.")
    # A lambda's reported label includes its line for navigation, but that line can change between baseline scans.
    return f"{_LAMBDA_POSITION.sub('<lambda>', symbol)}{_ORDINAL_SEPARATOR}{ordinal}"


def compute_identity_for(tool_language: str, rule_id: str, path: str, subject: str) -> str:
    """Hash the ratified identity under an explicit tool language.

    An explicit language token lets conformance tests compare identity digests across implementations.

    Args:
        tool_language: One of go, php, py, rs, or ts.
        rule_id: Native rule id, never a concept id.
        path: Project-relative POSIX path.
        subject: Subject from :func:`baseline_subject`.

    Returns:
        16 lowercase hex characters.
    """
    joined = "\0".join([tool_language, rule_id, path, subject])
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


def declaration_spans(tree: ast.AST | None) -> tuple[DeclarationSpan, ...]:
    """Collect class, function and lambda declarations in one parsed file, innermost first.

    The runner uses the closest matching span to give findings on one declaration a shared position.
    Parsed spans reserve ordinal slots even for matching declarations that produced no findings.

    Args:
        tree: Parsed module AST, or ``None`` for a text file or a file that failed to parse.

    Returns:
        Declarations ordered innermost first, so the first span containing a line belongs to the closest declaration.
        With no tree or no declarations, the tuple is empty and the resolver uses the finding's reported line, or 1 if no positive line is available.
    """
    # Text-only and bounded scans fall back to reported locations because no parsed declaration spans are available.
    if tree is None:
        return ()
    if isinstance(tree, ast.Module) and tree.body and hasattr(tree.body[0], "parent"):
        return _module_declaration_spans(tree)
    spans: list[DeclarationSpan] = []
    pending = [(tree, "")]
    # Carry each enclosing name through the walk so methods with the same short name can keep separate reviews.
    while pending:
        node, prefix = pending.pop()
        # A finding on a decorator belongs to the same declaration as a finding on the definition line.
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            start = min((decorator.lineno for decorator in node.decorator_list), default=node.lineno)
            prefix = f"{prefix}.{node.name}" if prefix else node.name
            is_function = not isinstance(node, ast.ClassDef)
            spans.append(DeclarationSpan(start, node.end_lineno or node.lineno, node.name, prefix, is_function))
        # Anonymous functions use an ordinal within their scope to keep the identity free of line numbers.
        elif isinstance(node, ast.Lambda):
            name = f"{prefix}.<lambda>" if prefix else "<lambda>"
            spans.append(DeclarationSpan(node.lineno, node.end_lineno or node.lineno, "<lambda>", name))
        pending.extend((child, prefix) for child in child_nodes(node))
    return tuple(sorted(spans, key=lambda span: (span.end - span.start, span.start)))


def _module_declaration_spans(tree: ast.Module) -> tuple[DeclarationSpan, ...]:
    """Collect a module's declarations from its node index, without walking it again.

    Args:
        tree: Parsed module with parent links.

    Returns:
        Declarations ordered innermost first.
    """
    spans: list[DeclarationSpan] = []
    # The index lists an enclosing declaration before the ones inside it, so its full name is known when they need it.
    names: dict[ast.AST, str] = {}
    for node in nodes_of_type(tree, SCOPE_TYPES):
        owner = getattr(node, "parent", None)
        while owner is not None and owner not in names:
            owner = getattr(owner, "parent", None)
        prefix = names[owner] if owner is not None else ""
        if isinstance(node, ast.Lambda):
            spans.append(DeclarationSpan(node.lineno, node.end_lineno or node.lineno, "<lambda>", f"{prefix}.<lambda>" if prefix else "<lambda>"))
            continue
        name = f"{prefix}.{node.name}" if prefix else node.name
        names[node] = name
        start = min((decorator.lineno for decorator in node.decorator_list), default=node.lineno)
        spans.append(DeclarationSpan(start, node.end_lineno or node.lineno, node.name, name, not isinstance(node, ast.ClassDef)))
    return tuple(sorted(spans, key=lambda span: (span.end - span.start, span.start)))


class DeclarationPositionResolver:
    """Place a finding on its declaration, and list every same-named declaration in its file.

    The list is what makes the ordinal count declarations rather than findings. Without it a clean earlier
    declaration takes no slot, so the day it first warns it takes the later declaration's ordinal and stored review.

    Stable contract: with the parsed spans present, a declaration's ordinal does not depend on which findings this run emitted.
    A variable or class is ranked after the functions with its name, and a variable only while it has a finding.
    """

    def __init__(self, spans_by_file: Mapping[str, tuple[DeclarationSpan, ...]]) -> None:
        """Keep the parsed declarations of every file in this run.

        Args:
            spans_by_file: Declarations per display path, from :func:`declaration_spans`.

        Returns:
            None; the resolver retains the supplied mapping.
        """
        self._spans_by_file = spans_by_file
        self._declared_by_name: dict[str, dict[str, set[int]]] = {}
        self._spans_by_name: dict[str, tuple[dict[str, list[DeclarationSpan]], dict[str, list[DeclarationSpan]]]] = {}
        self._positions: dict[tuple[str, str, int], int] = {}

    def __call__(self, finding: Finding) -> int:
        """Find the declaration's first line so several findings on it can share one ordinal.
        When no declaration matches, use the reported location to rank the finding.

        Args:
            finding: The finding whose symbol names its declaration.

        Returns:
            The enclosing same-named declaration's start line, or the finding's positive line; 1 if its line is absent or nonpositive.
        """
        # Findings without a source line use the first position only for ranking their baseline identity.
        line = _default_declaration_position(finding)
        symbol = finding.symbol
        # Without a symbol there is no declaration to rank, and every symbol-less finding of one file shares a key anyway.
        if not symbol:
            return line
        key = (finding.file_path, symbol, line)
        known = self._positions.get(key)
        if known is None:
            enclosing = self._enclosing_matching_span(finding.file_path, symbol, line)
            known = enclosing.start if enclosing is not None else line
            self._positions[key] = known
        return known

    def same_named_positions(self, finding: Finding) -> tuple[int, ...]:
        """List the declaration positions that reserve ordinals for this finding's symbol.
        Include declarations that produced no findings so a previously reviewed sibling cannot pass its review to them.

        Args:
            finding: The finding whose symbol is looked up.

        Returns:
            Sorted unique start lines. An empty tuple contributes no extra positions to ordinal ranking.
            The result is empty for a missing symbol or when the file has no matching declarations.
        """
        symbol = finding.symbol
        # A finding without a symbol has no same-named declarations to rank against.
        if not symbol:
            return ()
        name = _LAMBDA_POSITION.sub("<lambda>", symbol) if "<" in symbol else symbol
        by_qualified_name, by_name = self._named_spans(finding.file_path)
        # A report on `Widget.validate` must not use the review reserved for `Form.validate`.
        if "." in name:
            return tuple(sorted({span.start for span in by_qualified_name.get(name, ())}))
        # Match bare symbols only against siblings sharing the enclosing declaration's qualified scope.
        enclosing = self._enclosing_matching_span(finding.file_path, symbol, _default_declaration_position(finding))
        # A finding outside every declaration with its name ranks on its own line only.
        if enclosing is None:
            return ()
        return tuple(sorted({span.start for span in by_name.get(name, ()) if span.qualified_name == enclosing.qualified_name}))

    def declared_positions(self, finding: Finding) -> frozenset[int]:
        """List the functions whose full name is exactly this finding's symbol.
        They rank before everything else with that name, so fixing a variable or a class never moves a reviewed function.

        Args:
            finding: The finding whose symbol is looked up.

        Returns:
            Start lines of the matching functions. Empty for a missing symbol, a lambda, or a name that no function has.
        """
        symbol = finding.symbol
        if not symbol or "<lambda" in symbol:
            return frozenset()
        declared = self._declared_by_name.get(finding.file_path)
        if declared is None:
            declared = {}
            for span in self._spans_by_file.get(finding.file_path, ()):
                if span.is_function:
                    declared.setdefault(span.qualified_name, set()).add(span.start)
            self._declared_by_name[finding.file_path] = declared
        return frozenset(declared.get(symbol, ()))

    def _enclosing_matching_span(self, path: str, symbol: str, line: int) -> DeclarationSpan | None:
        """Select the innermost matching declaration span enclosing the finding line.

        Args:
            path: File containing the declarations.
            symbol: Finding symbol, with any generated lambda marker.
            line: 1-based line number of the finding.

        Returns:
            The closest matching declaration span containing line, or None when no declaration matches.
        """
        name = _LAMBDA_POSITION.sub("<lambda>", symbol) if "<" in symbol else symbol
        by_qualified_name, by_name = self._named_spans(path)
        # A dotted symbol names its owner too. Each list keeps the innermost-first order of the file's spans.
        spans = (by_qualified_name if "." in name else by_name).get(name, ())
        return next((span for span in spans if span.start <= line <= span.end), None)

    def _named_spans(self, path: str) -> tuple[dict[str, list[DeclarationSpan]], dict[str, list[DeclarationSpan]]]:
        """Group one file's spans by qualified name and by plain name, once per file.

        Args:
            path: Display path of the file.

        Returns:
            The two groupings, each keeping the file's span order.
        """
        known = self._spans_by_name.get(path)
        if known is None:
            by_qualified_name: dict[str, list[DeclarationSpan]] = {}
            by_name: dict[str, list[DeclarationSpan]] = {}
            for span in self._spans_by_file.get(path, ()):
                by_qualified_name.setdefault(span.qualified_name, []).append(span)
                by_name.setdefault(span.name, []).append(span)
            known = (by_qualified_name, by_name)
            self._spans_by_name[path] = known
        return known


def declaration_position_from_spans(spans_by_file: Mapping[str, tuple[DeclarationSpan, ...]]) -> DeclarationPositionResolver:
    """Build the resolver that maps a finding to the line its declaration begins on.

    The runner passes the result into baseline matching, so the ordinal counts declarations rather than lines:
    inserting code above a function moves its line and not its ordinal.

    Args:
        spans_by_file: Declarations per display path, from :func:`declaration_spans`.

    Returns:
        A resolver returning the enclosing declaration's start line, or the finding's positive line or 1 when no declaration matches.
        Its ranking list is empty for absent symbols. For a qualified symbol it lists positions in the matching scope.
    """
    return DeclarationPositionResolver(spans_by_file)


def _default_declaration_position(finding: Finding) -> int:
    """Use the finding's reported line to rank its declaration when the caller supplies no resolver.

    Args:
        finding: Finding whose reported line supplies the fallback declaration position.

    Returns:
        Its positive start line, or 1 when the line is absent or nonpositive.
    """
    return finding.line if finding.line is not None and finding.line > 0 else 1


def finding_identities(
    findings: Sequence[Finding],
    declaration_position: Callable[[Finding], int] | None = None,
) -> tuple[FindingIdentity | None, ...]:
    """Name every eligible finding in one run, ranking same-named declarations as it goes.

    This is the single entry point baseline generation and matching both use, so a written identity and a
    matched identity can never be computed two different ways.

    Args:
        findings: This run's findings, in any order.
        declaration_position: Resolver for declaration start lines; None uses each finding's positive line or 1 when unavailable.

    Returns:
        One entry per input finding, aligned by index; ``None`` where the finding is sensitive or its symbol carries
        the ordinal separator, and so has no identity. A new identity for a finding without a symbol uses its normalized message.

    Raises:
        BaselineIdentityError: When a finding that needs a new identity has neither a symbol nor a nonempty message.
    """
    position = declaration_position or _default_declaration_position
    ranks = _symbol_ranks(findings, position)
    identities: list[FindingIdentity | None] = []
    for index, finding in enumerate(findings):
        # A sensitive finding is skipped before any hashing, so its contents never enter a stored identity; a symbol
        # carrying the ordinal separator is skipped too, since no subject built from it could be unambiguous.
        if not has_baseline_identity(finding):
            identities.append(None)
            continue
        # Reuse the name assigned over the whole scan so consumers such as the hook publish the same identity for a subset.
        if finding.baseline_identity is not None and finding.baseline_subject is not None:
            identities.append(
                FindingIdentity(
                    identity=finding.baseline_identity,
                    subject=finding.baseline_subject,
                    declaration_key=_stored_declaration_key(finding, finding.baseline_subject),
                    declaration_count=finding.declaration_count,
                    has_moved_ordinal=finding.has_moved_ordinal,
                )
            )
            continue
        rank = ranks[index]
        subject = baseline_subject(finding, rank.ordinal)
        identities.append(
            FindingIdentity(
                identity=compute_identity_for(TOOL_LANGUAGE, finding.rule_id, finding.file_path, subject),
                subject=subject,
                declaration_key=_declaration_key(finding, position),
                declaration_count=rank.declaration_count,
                has_moved_ordinal=rank.has_moved,
            )
        )
    return tuple(identities)


def _symbol_ranks(findings: Sequence[Finding], position: Callable[[Finding], int]) -> tuple[_SymbolRank, ...]:
    """Rank each symbol-bearing finding's declaration among same-named declarations in its file.

    Findings with the same file, symbol and resolved position share an ordinal. Distinct positions in that group get different ordinals.
    Ranks follow the current declaration order, so inserting or removing an earlier declaration can change later ordinals.
    Functions with exactly this name rank first. Anything else, such as a variable, has a slot only while it has a finding.
    Classes come before variables, and one that has a finding keeps a slot for the others, so neither can take its review later.

    Args:
        findings: Findings to rank in their input order; ineligible and symbol-less entries take no slot.
        position: Declaration-position resolver; its optional same_named_positions and declared_positions methods add parsed
            declarations without findings.

    Returns:
        Aligned ranks, with ordinal 0 for entries that need no symbol ordinal.
    """
    functions: dict[tuple[str, str], frozenset[int]] = {}
    declarations: dict[tuple[str, str], set[int]] = {}
    classes: dict[tuple[str, str], set[int]] = {}
    others: dict[tuple[str, str], set[int]] = {}
    v3_slots: dict[tuple[str, str], set[int]] = {}
    same_named = getattr(position, "same_named_positions", None)
    declared = getattr(position, "declared_positions", None)
    # Reserve declaration slots before assigning ordinals so a clean sibling cannot shift later reviews.
    for finding in findings:
        # Findings without an eligible declaration cannot reserve a slot in this ranking.
        if finding.symbol and has_baseline_identity(finding):
            key = (finding.file_path, _LAMBDA_POSITION.sub("<lambda>", finding.symbol))
            line = position(finding)
            namesakes = same_named(finding) if same_named is not None else ()
            if key not in functions:
                functions[key] = declared(finding) if declared is not None else frozenset()
            declarations.setdefault(key, set(functions[key])).update(namesakes)
            v3_slots.setdefault(key, set()).update({line, *namesakes})
            classes.setdefault(key, set())
            others.setdefault(key, set())
            # A function's finding must not reserve a slot for a clean class, or fixing the function would move a variable.
            if line not in functions[key]:
                classes[key].update(set(namesakes) - functions[key])
                others[key].add(line)

    v3_order = {key: sorted(lines) for key, lines in v3_slots.items()}
    order = {key: [*sorted(functions[key]), *sorted(classes[key]), *sorted(others[key] - classes[key])] for key in v3_order}
    ranks: list[_SymbolRank] = []
    # Emit one ordinal per original finding so the runner can pair it with the right report row.
    for finding in findings:
        # Only findings eligible for a baseline identity with a symbol need ranking. The others keep their input slot with zero.
        if not finding.symbol or not has_baseline_identity(finding):
            ranks.append(_SymbolRank())
            continue
        key = (finding.file_path, _LAMBDA_POSITION.sub("<lambda>", finding.symbol))
        line = position(finding)
        index = order[key].index(line)
        ranks.append(_SymbolRank(index + 1, len(declarations[key]), index != v3_order[key].index(line)))
    return tuple(ranks)


def _stored_declaration_key(finding: Finding, subject: str) -> str:
    """Name the declaration of a finding that already carries its subject, without re-deriving a position.

    The subject already names one declaration, so two findings carrying one subject share a key and are counted,
    never reported as a collision.

    Args:
        finding: Finding whose symbol determines whether the key is file-level.
        subject: Already stored subject identifying the declaration for a symbol-bearing finding.

    Returns:
        The shared file-level key for a symbol-less finding, otherwise a key containing its stored subject.
    """
    if not finding.symbol:
        return "declaration:file"
    return f"declaration:subject:{subject}"


def _declaration_key(finding: Finding, position: Callable[[Finding], int]) -> str:
    """Name the declaration a finding sits on, for collision detection only.

    A file-level finding names no declaration at all, so every symbol-less occurrence shares one key and is
    matched by count; keying them by message would report two measurements of one file as an unresolvable collision.

    Args:
        finding: Finding whose symbol determines whether a declaration position is needed.
        position: Resolver called only for symbol-bearing findings to locate their declaration.

    Returns:
        The shared file-level key for a symbol-less finding, otherwise a key containing its resolved position.
    """
    if not finding.symbol:
        return "declaration:file"
    return f"declaration:{position(finding)}"
