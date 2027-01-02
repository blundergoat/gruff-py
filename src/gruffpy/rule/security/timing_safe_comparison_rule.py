"""Find ordinary equality comparisons on computed secret digests.

Ordinary equality need not run in constant time. The rule recognizes computed HMACs and password-derived keys.
It requires a credential-related name before reporting a plain hash, which can also identify public content.

Follow values computed in the same scope or returned by a top-level helper in the module.
The rule ignores ``compare_digest()`` calls and comparisons against constants.
A recognized session text-fingerprint key alone does not make a plain hash look credential-related.
"""

import ast
import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.parser.node_index import child_nodes
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import Rule
from gruffpy.rule.security._security_node_helper import (
    Imports,
    import_aliases,
    names_bound_without_value,
    qualified_call_name,
    scope_assignments,
    scope_nodes,
    scopes_with_imports,
)

_NO_DIGEST = 0
_HASH_DIGEST = 1
_MAC_DIGEST = 2
_DIGEST_LABELS: dict[int, tuple[str, str]] = {_HASH_DIGEST: ("hash", "hash"), _MAC_DIGEST: ("hmac", "HMAC")}
# Calls that return a digest directly. A password keys pbkdf2_hmac and scrypt, so their results are as secret as a MAC.
_DIGEST_CALLS: dict[str, int] = {"hmac.digest": _MAC_DIGEST, "hashlib.pbkdf2_hmac": _MAC_DIGEST, "hashlib.scrypt": _MAC_DIGEST}
# Recognize HMAC constructors separately when tracing receivers of digest() or hexdigest().
_MAC_OBJECT_CALLS = frozenset({"hmac.new", "hmac.HMAC"})
_DIGEST_METHODS = frozenset({"digest", "hexdigest"})
# Methods and calls whose result carries the same digest in another spelling.
_RECODING_METHODS = frozenset({"decode", "encode", "hex", "lower", "lstrip", "rstrip", "strip", "upper"})
_RECODING_CALLS = frozenset(
    {
        "base64.b16encode",
        "base64.b32encode",
        "base64.b64encode",
        "base64.standard_b64encode",
        "base64.urlsafe_b64encode",
        "binascii.b2a_base64",
        "binascii.b2a_hex",
        "binascii.hexlify",
    }
)
_RECODING_BUILTINS = frozenset({"bytes", "str"})
# Name words that make a plain-hash comparison a secret comparison. key and token are left out on purpose: they name
# cache keys and pagination tokens far more often than secrets, and auth, session and csrf still cover authToken,
# sessionToken and csrfToken.
_SECRET_WORDS = frozenset({"auth", "credential", "csrf", "mac", "nonce", "otp", "password", "secret", "session", "sign", "signature"})
_NAME_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_SOURCE_NEEDLES: tuple[str, ...] = ("hashlib", "hmac")
_REMEDIATION = (
    "Compare MACs, signatures and secret digests with `hmac.compare_digest()` or `secrets.compare_digest()`, "
    "so the time taken does not reveal how many bytes matched."
)


class TimingSafeComparisonRule(Rule):
    """Detect a computed HMAC, or a computed hash beside a secret-looking name, compared with ``==`` or ``!=``."""

    ID = "security.timing-safe-comparison"

    def definition(self) -> RuleDefinition:
        """Describe the timing-safe comparison rule as a medium-confidence warning.

        Returns:
            Definition for the rule under the security pillar, enabled by default.
        """
        return RuleDefinition(
            id=self.ID,
            name="Digest compared without constant time",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.MEDIUM,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Report each ``==`` or ``!=`` comparison of a secret digest against a value that is not a constant.

        Each module, class and function body is read as its own scope.

        Args:
            unit: Parsed source file to inspect.
            context: Rule execution context (unused - no thresholds).

        Returns:
            One finding per qualifying comparison; empty when the file has no syntax tree or never names hashlib or hmac.
            A comparison whose values chain through more assignments than Python's recursion limit allows is not reported.
        """
        if unit.tree is None or not any(needle in unit.source for needle in _SOURCE_NEEDLES):
            return []
        definition = self.definition()
        module = _ModuleFacts.from_tree(unit.tree)
        findings: list[Finding] = []
        for scope, nodes, aliases in scopes_with_imports(unit.tree):
            digests = _ScopeDigests(module, nodes, _parameter_names(scope), aliases, reads_helpers=True)
            for node in nodes:
                if isinstance(node, ast.Compare):
                    try:
                        kind = digests.comparison_kind(node)
                    except RecursionError:
                        # Each assignment followed costs several frames, so a few hundred chained names would otherwise end the scan.
                        continue
                    if kind != _NO_DIGEST:
                        findings.append(_build_finding(definition, unit, node, kind))
        return findings


@dataclass(slots=True)
class _ModuleFacts:
    """What one module imports, which names it binds only to constants, and the functions defined at its top level.

    Attributes:
        aliases: Imported names with the dotted paths they import.
        constants: Module-level names every one of whose assignments is a literal constant.
        functions: Top-level functions by name, read when a comparison calls one.
        helper_kinds: Digest kind each top-level function returns, filled on first use.
    """

    aliases: Imports
    constants: frozenset[str]
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef]
    helper_kinds: dict[str, int] = field(default_factory=dict)

    @classmethod
    def from_tree(cls, tree: ast.AST) -> "_ModuleFacts":
        """Read the imports, constant names and top-level functions of a module.

        Args:
            tree: Parsed module.

        Returns:
            Facts with no helper kinds judged yet.
        """
        nodes = scope_nodes(tree)
        assignments = scope_assignments(nodes)
        rebound = names_bound_without_value(nodes, assignments)
        constants = frozenset(
            name for name, values in assignments.items() if name not in rebound and all(isinstance(value, ast.Constant) for value in values)
        )
        body = tree.body if isinstance(tree, ast.Module) else []
        functions = {statement.name: statement for statement in body if isinstance(statement, ast.FunctionDef | ast.AsyncFunctionDef)}
        return cls(aliases=import_aliases(nodes), constants=constants, functions=functions)

    def helper_kind(self, name: str) -> int:
        """Return the digest kind the top-level function called name returns, judged from its own body.

        The helper's own calls to other helpers are not followed, so helpers never chain.

        Args:
            name: Called name.

        Returns:
            The strongest digest kind among the helper's return values; no digest for a name that is not a top-level function.
        """
        if name in self.helper_kinds:
            return self.helper_kinds[name]
        self.helper_kinds[name] = _NO_DIGEST
        function = self.functions.get(name)
        if function is None:
            return _NO_DIGEST
        nodes = scope_nodes(function)
        digests = _ScopeDigests(self, nodes, _parameter_names(function), import_aliases(nodes, self.aliases), reads_helpers=False)
        returned = (node.value for node in nodes if isinstance(node, ast.Return) and node.value is not None)
        kind = max((digests.kind_of(value) for value in returned), default=_NO_DIGEST)
        self.helper_kinds[name] = kind
        return kind


class _ScopeDigests:
    """Judges the digest kind of expressions in one scope from the values that scope assigns to names.

    Assignment order is ignored, so a name assigned a digest anywhere in the scope counts.
    """

    def __init__(
        self,
        module: _ModuleFacts,
        nodes: list[ast.AST],
        parameters: frozenset[str],
        aliases: Mapping[str, str],
        *,
        reads_helpers: bool,
    ) -> None:
        """Read one scope's assignments and hold them with its parameters.

        Args:
            module: Facts about the enclosing module.
            nodes: Nodes of the scope, as scope_nodes lists them.
            parameters: The scope's parameter names, which are never constants.
            aliases: Imported names visible at calls in this scope.
            reads_helpers: Whether a call to a top-level function is judged from that function's body; False inside a helper.

        Returns:
            None. Name kinds are judged on first use.
        """
        self._module = module
        self._assignments = scope_assignments(nodes)
        # A name also bound by unpacking, a loop or an augmented assignment can hold a value no recorded assignment shows.
        self._rebound = names_bound_without_value(nodes, self._assignments)
        self._parameters = parameters
        self._aliases = aliases
        self._reads_helpers = reads_helpers
        self._name_kinds: dict[str, int] = {}

    def comparison_kind(self, node: ast.Compare) -> int:
        """Return the digest kind a single ``==`` or ``!=`` comparison reveals, or no digest when it is safe to report nothing.

        Args:
            node: Comparison to judge.

        Returns:
            The strongest digest kind on either side when neither side is a constant; a plain hash counts only beside a secret name.
        """
        if len(node.ops) != 1 or not isinstance(node.ops[0], ast.Eq | ast.NotEq):
            return _NO_DIGEST
        left, right = node.left, node.comparators[0]
        if self._is_constant(left) or self._is_constant(right):
            return _NO_DIGEST
        kind = max(self.kind_of(left), self.kind_of(right))
        if kind == _HASH_DIGEST and not (_names_secret(left) or _names_secret(right)):
            return _NO_DIGEST
        return kind

    def kind_of(self, expression: ast.expr) -> int:
        """Return the digest kind of an expression: a digest computed here, or a slice, concatenation or encoding of one.

        Args:
            expression: Expression to judge.

        Returns:
            The digest kind, or no digest when nothing in the scope shows one.
        """
        if isinstance(expression, ast.Name):
            return self._name_kind(expression.id)
        if isinstance(expression, ast.Subscript):
            return self.kind_of(expression.value)
        if isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.Add):
            return max(self.kind_of(expression.left), self.kind_of(expression.right))
        if isinstance(expression, ast.JoinedStr):
            parts = (part.value for part in expression.values if isinstance(part, ast.FormattedValue))
            return max((self.kind_of(part) for part in parts), default=_NO_DIGEST)
        if isinstance(expression, ast.Call):
            return self._call_kind(expression)
        return _NO_DIGEST

    def _name_kind(self, name: str) -> int:
        """Return the strongest digest kind among the values the scope assigns to name.

        Args:
            name: Assigned name.

        Returns:
            The digest kind; a name assigned from itself counts as no digest while it is being judged.
        """
        if name in self._name_kinds:
            return self._name_kinds[name]
        self._name_kinds[name] = _NO_DIGEST
        kind = max((self.kind_of(value) for value in self._assignments.get(name, [])), default=_NO_DIGEST)
        self._name_kinds[name] = kind
        return kind

    def _call_kind(self, call: ast.Call) -> int:
        """Return the digest kind a call produces.

        Args:
            call: Call to judge.

        Returns:
            A MAC for hmac.digest, pbkdf2_hmac and scrypt; the hash object's kind for digest() and hexdigest(); the argument's
            or receiver's kind for an encoding; a top-level helper's returned kind; otherwise no digest.
        """
        target = qualified_call_name(call, self._aliases)
        if target in _DIGEST_CALLS:
            return _DIGEST_CALLS[target]
        if target in _RECODING_CALLS and call.args:
            return self.kind_of(call.args[0])
        function = call.func
        if isinstance(function, ast.Attribute) and function.attr in _DIGEST_METHODS:
            return self._hash_object_kind(function.value, set())
        if isinstance(function, ast.Attribute) and function.attr in _RECODING_METHODS:
            return self.kind_of(function.value)
        if isinstance(function, ast.Name) and function.id in _RECODING_BUILTINS and len(call.args) == 1:
            return self.kind_of(call.args[0])
        if isinstance(function, ast.Name) and self._reads_helpers and function.id not in self._assignments and function.id not in self._parameters:
            return self._module.helper_kind(function.id)
        return _NO_DIGEST

    def _hash_object_kind(self, expression: ast.expr, seen: set[str]) -> int:
        """Return the digest kind of the hash object whose digest() or hexdigest() is called.

        Args:
            expression: Receiver of the digest call: a constructor call, or a name the scope assigns one to.
            seen: Names already followed, so a name assigned from itself ends the search.

        Returns:
            A MAC for hmac.new or hmac.HMAC, a hash for any other hashlib call, otherwise no digest.
        """
        if isinstance(expression, ast.Name) and expression.id not in seen:
            seen.add(expression.id)
            values = self._assignments.get(expression.id, [])
            return max((self._hash_object_kind(value, seen) for value in values), default=_NO_DIGEST)
        if not isinstance(expression, ast.Call):
            return _NO_DIGEST
        target = qualified_call_name(expression, self._aliases) or ""
        if target in _MAC_OBJECT_CALLS:
            return _MAC_DIGEST
        if target.startswith("hashlib.") and target not in _DIGEST_CALLS:
            return _HASH_DIGEST
        return _NO_DIGEST

    def _is_constant(self, expression: ast.expr) -> bool:
        """Return whether a compared value is a literal, or a non-parameter name every binding of which is a literal.

        Args:
            expression: One side of a comparison.

        Returns:
            True for a literal such as ``None`` or ``""``, or a name every one of whose assignments in reach is a literal.
            False for a name the scope also binds another way, such as ``_, expected = header.split("=")``.
        """
        if isinstance(expression, ast.Constant):
            return True
        if not isinstance(expression, ast.Name) or expression.id in self._parameters or expression.id in self._rebound:
            return False
        if expression.id in self._assignments:
            return all(isinstance(value, ast.Constant) for value in self._assignments[expression.id])
        return expression.id in self._module.constants


def _parameter_names(scope: ast.AST) -> frozenset[str]:
    """Return the parameter names of a function scope.

    Args:
        scope: Module, class or function node.

    Returns:
        Every positional, keyword, star and double-star parameter name; empty for a module or class.
    """
    if not isinstance(scope, ast.FunctionDef | ast.AsyncFunctionDef):
        return frozenset()
    arguments = scope.args
    names = [argument.arg for argument in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs)]
    names.extend(argument.arg for argument in (arguments.vararg, arguments.kwarg) if argument is not None)
    return frozenset(names)


def _names_secret(expression: ast.expr) -> bool:
    """Return whether a name or attribute in an expression, split into words, carries a secret word.

    A literal ``session.get()`` key ending in ``text_hash`` can identify a content fingerprint. When the key has no
    secret words, only the arguments contribute secret names.

    Args:
        expression: One side of a comparison.

    Returns:
        True when some identifier word is in the secret-word set.
    """
    pending: list[ast.AST] = [expression]
    while pending:
        node = pending.pop()
        match node:
            case ast.Call(
                func=ast.Attribute(value=ast.Name(id="session"), attr="get"),
                args=[ast.Constant(value=str() as key), *_],
            ):
                words = [word.lower() for word in _NAME_WORD.findall(key)]
                if words[-2:] == ["text", "hash"] and _SECRET_WORDS.isdisjoint(words):
                    pending.extend(node.args)
                    pending.extend(node.keywords)
                    continue
        identifier = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""
        if any(word.lower() in _SECRET_WORDS for word in _NAME_WORD.findall(identifier)):
            return True
        pending.extend(child_nodes(node))
    return False


def _build_finding(definition: RuleDefinition, unit: AnalysisUnit, node: ast.Compare, kind: int) -> Finding:
    """Build the finding for a digest compared without constant time.

    Args:
        definition: Rule metadata supplying identity and classification.
        unit: Source unit supplying the displayed file path.
        node: Reported comparison.
        kind: Digest kind the comparison reveals.

    Returns:
        A finding naming the operator, with the operator and digest kind in its metadata.
    """
    label, display = _DIGEST_LABELS[kind]
    operator = "==" if isinstance(node.ops[0], ast.Eq) else "!="
    return Finding(
        rule_id=definition.id,
        message=f"Computed {display} compared with `{operator}` instead of `hmac.compare_digest()`.",
        file_path=unit.file.display_path,
        line=node.lineno,
        severity=definition.default_severity,
        pillar=definition.pillar,
        tier=definition.tier,
        confidence=definition.confidence,
        end_line=node.end_lineno,
        remediation=_REMEDIATION,
        secondary_pillars=definition.secondary_pillars,
        metadata={"comparison": operator, "digest": label},
    )
