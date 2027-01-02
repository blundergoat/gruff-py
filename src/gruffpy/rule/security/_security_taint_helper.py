"""Track bounded user-controlled values within one parsed Python scope.

Security rules use this helper while turning a user's endpoint into findings.
The finite sources cover request attributes, including cookies, uploaded files and the raw body,
``request.get_json()``, ``request.get_data()``, ``request.body()`` and FastAPI parameters.
``get``/``getlist`` preserve an already-tainted receiver, ``await`` preserves its operand, and the
standard base64 decoders and ``os.path.join``, under any name a same-file import gives them, preserve
a tainted argument. Consumer sanitisers win, reassignment can clear taint, and branches join safely.
A name counts as harmless where a check proved it, as after ``if not name.isalnum(): return``, until it gets a new value.
The sets of tainted names also hold ``upload.name`` when that attribute of ``upload`` can carry request text, so branches join both alike.
Every other call remains untainted under ADR-017's conservative posture.
"""

import ast
import re
from dataclasses import dataclass, field

from gruffpy.parser.node_index import child_nodes, walk_nodes, walk_subtree
from gruffpy.rule.security._security_node_helper import (
    call_target_name,
    import_aliases,
    imported_module_names,
    qualified_call_name,
    scope_bound_names,
    scope_nodes,
)

_REQUEST_ATTRS: frozenset[str] = frozenset(
    {"json", "form", "args", "GET", "POST", "COOKIES", "cookies", "FILES", "files", "body", "data", "query_params", "values"}
)
_BASE64_DECODERS = frozenset({"base64.b64decode", "base64.standard_b64decode", "base64.urlsafe_b64decode"})
_PATH_JOINS = frozenset({"os.path.join", "posixpath.join"})
# These checks leave no room for a slash, a dot or a colon, so the text cannot name another folder. As a whole host it can still be ``localhost``.
_CHARACTER_CHECKS: frozenset[str] = frozenset({"isalnum", "isalpha", "isdecimal", "isdigit", "isidentifier", "isnumeric", "isspace"})
# A pattern limits a value to one folder or address part when nothing in it can match a slash or a colon. So it has no bare dot, no negated
# class and no range between punctuation marks.
_PLAIN_PATTERN = re.compile(r"\^?(?:\\[AZbdws.\-]|\(\?:|[\w (){}|,+*?$\-]|\[-?(?:\w(?:-\w)?|\\[wds.\-]|[. ])*+-?\])*+")
# A condition that compares the folder of the full path is the containment check the path rule asks for. These parts of a path, and these calls
# with it, still show the folder. A file name, an ending or a size does not.
_PATH_RESOLVERS: frozenset[str] = frozenset({"abspath", "normpath", "realpath", "resolve"})
_FOLDER_PARTS: frozenset[str] = frozenset({"parent", "parents", "parts"})
_FOLDER_METHODS: frozenset[str] = frozenset({"absolute", "as_posix", "casefold", "encode", "lower", "lstrip", "replace", "rstrip", "strip", "upper"})
_COLLECTIONS: frozenset[str] = frozenset({"frozenset", "list", "set", "tuple"})
_PATH_CLASSES: frozenset[str] = frozenset({"Path", "PosixPath", "PurePath", "PurePosixPath", "PureWindowsPath", "WindowsPath"})
_FOLDER_CALLS: frozenset[str] = (
    _COLLECTIONS | _PATH_CLASSES | {"commonpath", "commonprefix", "dirname", "fsdecode", "fsencode", "fspath", "join", "normcase", "str"}
)
# Element 0 of what these return is the start of the path, folder included.
_SPLITTERS: frozenset[str] = frozenset({"partition", "rpartition", "rsplit", "split", "splitext"})
# The places where ``%`` and ``.format()`` insert a value. The group holds the name or number between the brackets.
_PERCENT_PLACEHOLDER = re.compile(r"(?<!%)%(?:\((\w+)\))?[^%a-zA-Z(]*[a-zA-Z]")
_BRACE_PLACEHOLDER = re.compile(r"\{(\w*)[^{}]*\}")
_LEAVING_CALLS: frozenset[str] = frozenset({"abort", "exit", "flask.abort", "sys.exit"})
_DIRECT_REQUEST_SOURCE_METHODS: frozenset[str] = frozenset({"get_json", "get_data", "body"})
# read() is here for uploads: request.files["model"].read() returns the bytes the user sent.
_REQUEST_ACCESSOR_METHODS: frozenset[str] = frozenset({"get", "getlist", "read"})
# A tainted name taints itself and its ``.name``. An uploaded file taints only itself.
_EVERY_PART: tuple[str, ...] = ("", ".name")
_FASTAPI_PARAM_SOURCES: frozenset[str] = frozenset({"Query", "Body", "Path", "Form", "Header", "Cookie", "File"})


@dataclass
class TaintMap:
    """Records which expression nodes evaluate to a tainted value.

    Tainted-ness is decided when the visitor reaches each expression in
    its lexical position, with the tainted-name set active at that point.

    Attributes:
        _tainted_expr_ids: ``id(expr)`` values for expressions the
            analyser concluded were tainted.
    """

    _tainted_expr_ids: set[int] = field(default_factory=set)

    def mark(self, expr: ast.expr) -> None:
        """Record the expression as tainted at its lexical position.

        Args:
            expr: Expression node to mark as tainted.

        Returns:
            None; adds the expression identity to this map's tainted set.
        """
        self._tainted_expr_ids.add(id(expr))

    def is_tainted(self, expr: ast.expr) -> bool:
        """Return whether the expression node was concluded tainted.

        Args:
            expr: Expression node to query.

        Returns:
            True if the analyser marked the expression as tainted.
        """
        return id(expr) in self._tainted_expr_ids


class TaintAnalyser:
    """Per-tree intra-procedural taint analyser.

    Consumer rules construct one instance with their sanitiser
    allowlist, call :meth:`analyse_tree` once per source file, and query
    the returned :class:`TaintMap` at every sink they walk.
    """

    def __init__(self, sanitisers: frozenset[str], has_clean_upload_names: bool = False, dots_leave_folder: bool = False) -> None:
        """Configure the analyser with a consumer-rule sanitiser allowlist.

        Args:
            sanitisers: Names of the calls and attributes whose result is harmless to this rule, such as secure_filename.
            has_clean_upload_names: Whether the framework has already reduced the ``.name`` of an uploaded file to its last part, as Django does.
            dots_leave_folder: Whether the text ``..`` is harmful to this rule, as it is in a file path.

        Returns:
            None; stores the settings on this analyser.
        """
        self._sanitisers = sanitisers
        self._has_clean_upload_names = has_clean_upload_names
        self._dots_leave_folder = dots_leave_folder

    def analyse_tree(self, tree: ast.AST) -> TaintMap:
        """Analyse a module and build a map for querying the taint of its expression nodes.

        Args:
            tree: AST to analyse; only module nodes are traversed.

        Returns:
            A fresh taint map; empty for a non-module tree or when no expression is marked tainted.
        """
        taint_map = TaintMap()
        if not isinstance(tree, ast.Module):
            return taint_map
        walker = _ScopeWalker(taint_map, self._sanitisers, imported_module_names(tree), tree, self._has_clean_upload_names, self._dots_leave_folder)
        walker.walk_body(tree.body, tainted=set())
        return taint_map


class _ScopeWalker:
    """Track user-controlled names while walking one lexical scope.

    Security consumers receive the resulting expression map for their sink checks.
    Users reach this walk after the parser accepts an endpoint or module body.

    Args:
        taint_map: Map where the walker records expressions derived from user input.
        sanitisers: Recognized call and attribute names that clear taint from their result.
        imported_modules: Imported names used to recognize request accessors in the scanned module.
        module: The parsed file, whose imports and compiled patterns are read.
        has_clean_upload_names: Whether the ``.name`` of an uploaded file is harmless.
        dots_leave_folder: Whether the text ``..`` is harmful.
    """

    def __init__(
        self,
        taint_map: TaintMap,
        sanitisers: frozenset[str],
        imported_modules: frozenset[str],
        module: ast.Module,
        has_clean_upload_names: bool,
        dots_leave_folder: bool,
    ) -> None:
        self._map = taint_map
        self._sanitisers = sanitisers
        self._imported_modules = imported_modules
        self._has_clean_upload_names = has_clean_upload_names
        self._dots_leave_folder = dots_leave_folder
        self._module = module
        self._aliases = import_aliases(scope_nodes(module))
        self._patterns = _compiled_patterns(module)
        self._checked: frozenset[str] = frozenset()
        self._words: frozenset[str] = frozenset()

    def walk_body(self, body: list[ast.stmt], tainted: set[str]) -> set[str]:
        """Walk statements in order, updating the supplied name set and recording tainted expressions in the shared map.

        Args:
            body: Statement list to walk. What its checks prove about a name holds until the list ends.
            tainted: Incoming tainted names, updated in place to reflect the names tainted on exit.

        Returns:
            The (mutated) tainted-name set after the body.
        """
        checked = self._checked
        for stmt in body:
            self._walk_stmt(stmt, tainted)
        # A name that got a new value in here is no longer checked afterwards.
        self._checked &= checked
        return tainted

    def _walk_stmt(self, stmt: ast.stmt, tainted: set[str]) -> None:
        """Update taint state for a statement or visit its remaining expressions.

        Supported scopes, assignments and branches receive their dedicated state handling.

        Args:
            stmt: Statement whose supported effects and expressions are inspected.
            tainted: Current tainted names, mutated by supported statement handlers.

        Returns:
            None; may update the supplied name set and record expression identities in the shared taint map.
        """
        if self._did_handle_scope_or_assignment(stmt, tainted):
            return
        if self._did_handle_branching(stmt, tainted):
            return
        self._visit_expressions_in(stmt, tainted)

    def _did_handle_scope_or_assignment(self, stmt: ast.stmt, tainted: set[str]) -> bool:
        """Handle supported nested scopes and assignments, recording tainted expressions in the shared map.

        Nested scopes use fresh name sets; defining a function or class clears its name in the enclosing set.

        Args:
            stmt: Statement checked for a function, class or supported assignment form.
            tainted: Enclosing tainted-name set, updated in place when a supported statement is handled.

        Returns:
            True when this handler processed the statement; False when another handler must inspect it.
        """
        if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
            self._walk_function(stmt)
            tainted.discard(stmt.name)
            return True
        if isinstance(stmt, ast.ClassDef):
            self.walk_body(stmt.body, set())
            tainted.discard(stmt.name)
            return True
        if isinstance(stmt, ast.Assign):
            self._walk_assign(stmt, tainted)
            return True
        if isinstance(stmt, ast.AnnAssign):
            self._walk_ann_assign(stmt, tainted)
            return True
        if isinstance(stmt, ast.AugAssign):
            self._walk_aug_assign(stmt, tainted)
            return True
        return False

    def _did_handle_branching(self, stmt: ast.stmt, tainted: set[str]) -> bool:
        """Handle supported conditional, loop and try statements, recording tainted expressions in the shared map.

        Args:
            stmt: Statement checked for a supported branching construct.
            tainted: Incoming tainted names, replaced in place with the branch handler's joined result.

        Returns:
            True when a branch handler processed the statement; False for other statement forms.
        """
        if isinstance(stmt, ast.If):
            self._walk_if(stmt, tainted)
            return True
        if isinstance(stmt, ast.For | ast.AsyncFor):
            self._walk_for(stmt, tainted)
            return True
        if isinstance(stmt, ast.While):
            self._walk_while(stmt, tainted)
            return True
        if isinstance(stmt, ast.Try | ast.TryStar):
            self._walk_try(stmt, tainted)
            return True
        if isinstance(stmt, ast.With | ast.AsyncWith):
            for item in stmt.items:
                self._visit_expr(item.context_expr, tainted)
                if item.optional_vars is not None:
                    self._apply_assignment(item.optional_vars, self._taint_left_by(item.context_expr, tainted), tainted)
            self.walk_body(stmt.body, tainted)
            return True
        if isinstance(stmt, ast.Match):
            self._walk_match(stmt, tainted)
            return True
        return False

    def _walk_function(self, function: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Walk a function with fresh taint state seeded by recognized request parameters.

        Expressions marked in the function are added to the shared taint map.

        Args:
            function: Function whose parameter syntax seeds a fresh name set before its body is visited.

        Returns:
            None; adds marked expression identities to the shared taint map.
        """
        scope = {f"{name}{part}" for name in _fastapi_param_sources(function) for part in _EVERY_PART}
        checked, words = self._checked, self._words
        self._checked = self._words = frozenset()
        outer, self._aliases = self._aliases, import_aliases(scope_nodes(function), self._aliases)
        self.walk_body(function.body, scope)
        self._checked, self._words, self._aliases = checked, words, outer

    def _walk_assign(self, stmt: ast.Assign, tainted: set[str]) -> None:
        """Visit an assigned value and propagate its taint to supported target names.

        Args:
            stmt: Plain assignment whose value is inspected before any target state changes.
            tainted: Current tainted names, updated or cleared for each supported target in place.

        Returns:
            None; records tainted value expressions in the shared map and updates the supplied name set.
        """
        self._visit_expr(stmt.value, tainted)
        parts = self._taint_left_by(stmt.value, tainted)
        for target in stmt.targets:
            self._apply_assignment(target, parts, tainted)

    def _walk_ann_assign(self, stmt: ast.AnnAssign, tainted: set[str]) -> None:
        """Propagate an annotated assignment's value taint to supported target names.

        An annotation without a value clears the supported target names from taint state.

        Args:
            stmt: Annotated assignment whose optional value is inspected when present.
            tainted: Current tainted names, mutated to reflect the value or its absence.

        Returns:
            None; records tainted value expressions in the shared map and updates the supplied name set.
        """
        parts: tuple[str, ...] = ()
        if stmt.value is not None:
            self._visit_expr(stmt.value, tainted)
            parts = self._taint_left_by(stmt.value, tainted)
        self._apply_assignment(stmt.target, parts, tainted)

    def _walk_aug_assign(self, stmt: ast.AugAssign, tainted: set[str]) -> None:
        """Mark a directly named augmented-assignment target when its right side is tainted.

        Existing tainted names are retained when the right side does not add taint.

        Args:
            stmt: Augmented assignment whose right-side expressions are visited.
            tainted: Current tainted names, extended in place for a tainted right side and direct name target.

        Returns:
            None; records tainted right-side expressions in the shared map and may extend the supplied name set.
        """
        self._visit_expr(stmt.value, tainted)
        parts = self._taint_left_by(stmt.value, tainted)
        if parts and isinstance(stmt.target, ast.Name):
            tainted.update(f"{stmt.target.id}{part}" for part in parts)
            # The added part was not in the text that an earlier condition checked.
            self._checked -= {stmt.target.id}

    def _walk_if(self, stmt: ast.If, tainted: set[str]) -> None:
        """Visit both conditional branches and retain their shared tainted names.

        Without an else branch, only incoming names still tainted after the if body survive.
        A branch that leaves the function never reaches the code after the conditional, so it takes no part in the join.

        Args:
            stmt: Conditional whose test is visited before both bodies are walked from separate incoming-state copies.
            tainted: Incoming names, replaced in place by the intersection of both branch exit sets.

        Returns:
            None; records tainted expressions in the shared map and replaces the supplied name set with the joined result.
        """
        self._visit_expr(stmt.test, tainted)
        outer = self._checked
        held, failed = self._checked_names(stmt.test, tainted)
        self._checked = outer | held
        if_tainted = self.walk_body(stmt.body, set(tainted))
        after_if, self._checked = self._checked, outer | failed
        else_tainted = self.walk_body(stmt.orelse, set(tainted))
        # Only a branch that carries on decides which names are still checked after the conditional.
        if _leaves(stmt.orelse, within_loop=True):
            self._checked = after_if
        elif not _leaves(stmt.body, within_loop=True):
            self._checked &= after_if
        joined = if_tainted if _leaves(stmt.orelse) else else_tainted if _leaves(stmt.body) else if_tainted & else_tainted
        tainted.clear()
        tainted.update(joined)

    def _walk_match(self, stmt: ast.Match, tainted: set[str]) -> None:
        """Visit every case with its condition and retain the names that stay tainted in all cases that carry on.

        Args:
            stmt: Match statement whose subject is visited before its cases.
            tainted: Incoming names, reduced in place to those that every case reaching the code below keeps.

        Returns:
            None; records tainted expressions in the shared map and updates the supplied name set.
        """
        self._visit_expr(stmt.subject, tainted)
        exits: list[set[str]] = []
        for case in stmt.cases:
            if case.guard is not None:
                self._visit_expr(case.guard, tainted)
            case_tainted = self.walk_body(case.body, set(tainted))
            if not _leaves(case.body):
                exits.append(case_tainted)
        tainted.intersection_update(*exits)

    def _checked_names(self, test: ast.expr, tainted: set[str]) -> tuple[set[str], set[str]]:
        """List the names a condition proves harmless.

        A name is harmless when only letters, digits or spaces can be in it, when a whole pattern without room for a slash matches it, when it
        equals a value the request did not supply, or when the condition compares the folder of its full path.

        Args:
            test: The condition to read.
            tainted: Current tainted names, which cannot serve as the list of allowed values.

        Returns:
            The names that are harmless when the condition holds, and those that are harmless when it fails.
        """
        match test:
            case ast.UnaryOp(op=ast.Not(), operand=inner):
                held, failed = self._checked_names(inner, tainted)
                return failed, held
            case ast.BoolOp(op=operator, values=parts):
                results = [self._checked_names(part, tainted) for part in parts]
                if isinstance(operator, ast.And):
                    return {name for held, _ in results for name in held}, set()
                return set(), {name for _, failed in results for name in failed}
            case ast.Compare(left=inner, ops=[ast.Is()], comparators=[ast.Constant(value=None)]):
                held, failed = self._checked_names(inner, tainted)
                return failed, held
            case ast.Compare(left=inner, ops=[ast.IsNot()], comparators=[ast.Constant(value=None)]):
                return self._checked_names(inner, tainted)
            case ast.Call(func=ast.Attribute(value=ast.Name(id=pattern), attr="fullmatch"), args=[ast.Name(id=name)]):
                return self._plain_word(name, self._patterns.get(pattern, ".")), set()
            case ast.Call(func=ast.Attribute(attr="fullmatch"), args=[ast.Constant(value=str(pattern)), ast.Name(id=name)]):
                return self._plain_word(name, pattern), set()
            case ast.Call(func=ast.Attribute(value=ast.Name(id=name), attr=check)) if check in _CHARACTER_CHECKS:
                return self._plain_word(name, r"\w+"), set()
            # Two request values, or a request value and its own cleaned form, can agree on any text.
            case ast.Compare(left=left, comparators=[right]) if self._mentions_request(left, tainted) == self._mentions_request(right, tainted):
                return set(), set()
            case ast.Compare(left=ast.Name(id=name), ops=[comparison], comparators=[allowed]) if not self._is_tainted(allowed, tainted):
                names = {name}
                # ``BASE in Path(name).resolve().parents`` checks the path on the right. In a path's text or parts, BASE can stand anywhere.
                is_listed = _lists_parents(allowed) or isinstance(allowed, ast.List | ast.Tuple | ast.Set)
                if isinstance(comparison, ast.Eq | ast.NotEq) or is_listed:
                    names |= _names_in_full_path(allowed)
                if isinstance(comparison, ast.In | ast.Eq):
                    return names, set()
                if isinstance(comparison, ast.NotIn | ast.NotEq):
                    return set(), names
            case ast.Call(func=ast.Attribute(attr="startswith"), args=[folder, *_]) if _also_starts_neighbours(folder):
                return set(), set()
            case ast.Call(func=ast.Attribute(value=path, attr="startswith" | "is_relative_to")):
                return _names_in_full_path(path), set()
            # A word somewhere in the path, such as ``".pdf"``, does not say which folder it is in.
            case ast.Compare(left=ast.Constant(value=str(word)), ops=[ast.In() | ast.NotIn()]) if "/" not in word and "\\" not in word:
                return set(), set()
            case ast.Compare(left=left, ops=[comparison], comparators=[right]):
                match left, right:
                    # A folder found at position 0 is where the path starts.
                    case ast.Call(func=ast.Attribute(value=path, attr="find" | "index")), ast.Constant(value=0):
                        left = path
                names = _names_in_full_path(left) | _names_in_full_path(right)
                if isinstance(comparison, ast.Eq | ast.In):
                    return names, set()
                if isinstance(comparison, ast.NotEq | ast.NotIn):
                    return set(), names
        return set(), set()

    def _mentions_request(self, node: ast.AST, tainted: set[str]) -> bool:
        """Look for request data anywhere inside one side of a comparison, also in calls that end its tracking, such as ``name.strip()``.

        Args:
            node: Expression on one side of the comparison, or a part of it.
            tainted: Names that hold request data at this point.

        Returns:
            True when any part is request data that no condition has checked. False for a call to one of the rule's cleaning functions,
            because comparing a name with ``secure_filename(name)`` does prove that the name is clean.
        """
        if isinstance(node, ast.Call):
            target = call_target_name(node)
            if target is not None and target.split(".")[-1] in self._sanitisers:
                return False
        if isinstance(node, ast.expr) and self._is_tainted(node, tainted):
            return True
        return any(self._mentions_request(child, tainted) for child in child_nodes(node))

    def _plain_word(self, name: str, pattern: str) -> set[str]:
        """Accept a name that a pattern limits to one folder or address part, and remember that it was not compared with known values.

        Args:
            name: Name whose whole value matches the pattern.
            pattern: Regular expression, or a dot when the file does not show it.

        Returns:
            The name, or an empty set when the pattern has room for a slash, or for ``..`` in a path that nothing else checks for it.
        """
        if not _PLAIN_PATTERN.fullmatch(pattern):
            return set()
        if self._dots_leave_folder and _matches_parent_folder(pattern) and not _rejects_dots(self._module, name):
            return set()
        self._words |= {name}
        return {name}

    def _walk_for(self, stmt: ast.For | ast.AsyncFor, tainted: set[str]) -> None:
        """Visit a for loop and retain taint shared by its incoming, body and else states.

        The loop's own names take the taint of the iterable, because each element of a request list is request data.

        Args:
            stmt: For or async-for loop whose iterable, body and else expressions are inspected.
            tainted: Incoming names, replaced in place by their intersection with the body and else exit sets.

        Returns:
            None; records tainted expressions in the shared map and replaces the supplied name set with the joined result.
        """
        self._visit_expr(stmt.iter, tainted)
        in_loop = set(tainted)
        self._apply_assignment(stmt.target, self._taint_left_by(stmt.iter, tainted), in_loop)
        self._forget_checks_on_names_set_in(stmt)
        body_tainted = self.walk_body(stmt.body, in_loop)
        orelse_tainted = self.walk_body(stmt.orelse, set(tainted))
        joined = body_tainted & orelse_tainted & tainted
        tainted.clear()
        tainted.update(joined)

    def _walk_while(self, stmt: ast.While, tainted: set[str]) -> None:
        """Visit a while loop and retain taint shared by its incoming, body and else states.

        Args:
            stmt: Loop whose test is visited before its body and else use separate incoming-state copies.
            tainted: Incoming names, replaced in place by their intersection with the body and else exit sets.

        Returns:
            None; records tainted expressions in the shared map and replaces the supplied name set with the joined result.
        """
        self._visit_expr(stmt.test, tainted)
        self._forget_checks_on_names_set_in(stmt)
        body_tainted = self.walk_body(stmt.body, set(tainted))
        orelse_tainted = self.walk_body(stmt.orelse, set(tainted))
        joined = body_tainted & orelse_tainted & tainted
        tainted.clear()
        tainted.update(joined)

    def _forget_checks_on_names_set_in(self, loop: ast.For | ast.AsyncFor | ast.While) -> None:
        """Drop earlier checks on names that a loop sets, because its next round starts with the new value.

        Args:
            loop: Loop about to be walked.

        Returns:
            None; updates the checked names.
        """
        if self._checked:
            self._checked -= scope_bound_names(scope_nodes(loop))

    def _walk_try(self, stmt: ast.Try | ast.TryStar, tainted: set[str]) -> None:
        """Join try-flow taint by intersecting the final-body result with handler exits.

        The else body follows the try-body state; the final body follows that result, while handlers start from incoming state.
        A handler that leaves the function takes no part in the join.

        Args:
            stmt: Try statement whose bodies and handlers are visited using the supported state-joining model.
            tainted: Incoming names, replaced in place with the computed intersection of exit states.

        Returns:
            None; records tainted expressions in the shared map and replaces the supplied name set with the joined result.
        """
        body_tainted = self.walk_body(stmt.body, set(tainted))
        handler_sets: list[set[str]] = []
        for handler in stmt.handlers:
            handler_tainted = self.walk_body(handler.body, set(tainted))
            if not _leaves(handler.body):
                handler_sets.append(handler_tainted)
        orelse_tainted = self.walk_body(stmt.orelse, set(body_tainted))
        finally_tainted = self.walk_body(stmt.finalbody, set(orelse_tainted))
        joined = finally_tainted
        for handler_set in handler_sets:
            joined &= handler_set
        tainted.clear()
        tainted.update(joined)

    def _apply_assignment(
        self,
        target: ast.expr,
        parts: tuple[str, ...],
        tainted: set[str],
    ) -> None:
        """Add or clear the supported names in an assignment target.

        Args:
            target: Assignment target. Direct names count, including through nested tuples and lists. Starred and other targets contribute no names.
            parts: What the value brings into the collected names, as _taint_left_by lists it. Empty for a harmless value.
            tainted: Current tainted names, updated in place for the collected targets.

        Returns:
            None; updates the supplied tainted-name set.
        """
        names = _names_from_target(target)
        self._checked -= names
        tainted.difference_update(f"{name}{part}" for name in names for part in _EVERY_PART)
        tainted.update(f"{name}{part}" for name in names for part in parts)

    def _taint_left_by(self, value: ast.expr, tainted: set[str]) -> tuple[str, ...]:
        """List what a name holds as request data after it is assigned a value.

        Args:
            value: Assigned expression, or the iterable whose elements a loop assigns.
            tainted: Current tainted names, read without mutation.

        Returns:
            Suffixes for the name: empty text for the name itself and ``.name`` for that attribute. No suffix at all for a harmless value.
        """
        if not self._is_tainted(value, tainted):
            return ()
        return ("",) if self._has_clean_name(value, tainted) else _EVERY_PART

    def _has_clean_name(self, value: ast.expr, tainted: set[str]) -> bool:
        """Tell an uploaded file from other request data by where it comes from.

        ``request.FILES`` holds only uploaded files. Django REST framework puts them into ``request.data`` too, whose other values have no ``.name``.

        Args:
            value: Expression whose ``.name`` is read.
            tainted: Current tainted names, with ``upload.name`` for each name that can hold something else.

        Returns:
            True when every value the expression can have, or can list, is an uploaded file, a constant or a name without request text.
        """
        match value:
            case ast.Constant():
                return True
            case ast.Name(id=name):
                return f"{name}.name" not in tainted
            case ast.Attribute(value=receiver, attr="FILES" | "data") if _is_request_object(receiver, self._imported_modules):
                return True
            case (
                ast.Subscript(value=holder)
                | ast.Attribute(value=holder, attr="file")
                | ast.Call(func=ast.Attribute(value=holder, attr="get" | "getlist"))
            ):
                return self._has_clean_name(holder, tainted)
            case ast.IfExp(body=first, orelse=second) | ast.BinOp(left=first, op=ast.Add(), right=second):
                return self._has_clean_name(first, tainted) and self._has_clean_name(second, tainted)
            case ast.BoolOp(values=choices):
                return all(self._has_clean_name(choice, tainted) for choice in choices)
        return False

    def _visit_expressions_in(self, stmt: ast.stmt, tainted: set[str]) -> None:
        """Visit a statement's child subtrees to record tainted expressions.

        This traversal records expression identities without applying statement assignment or branch semantics.

        Args:
            stmt: Statement whose direct children start recursive expression visits.
            tainted: Current name state read when classifying expressions; not mutated by this traversal.

        Returns:
            None; records matching expression identities in the shared taint map.
        """
        for child in child_nodes(stmt):
            self._visit_expr(child, tainted)

    def _visit_expr(self, node: ast.AST, tainted: set[str]) -> None:
        """Record supported tainted expressions throughout an AST subtree.

        Matching expression identities are added to the shared map before their child nodes are visited.

        Args:
            node: AST subtree whose expressions and descendants are inspected.
            tainted: Current name state read during classification; not mutated by this traversal.

        Returns:
            None; adds matching expression identities to the shared taint map.
        """
        if isinstance(node, ast.expr) and self._is_tainted(node, tainted):
            self._map.mark(node)
        for child in child_nodes(node):
            self._visit_expr(child, tainted)

    def _is_tainted(self, expr: ast.expr, tainted: set[str]) -> bool:
        """Classify an expression using the supported taint sources and propagation shapes.

        Args:
            expr: Expression checked by the primitive, compound or call classifier.
            tainted: Current names treated as tainted, read without mutation.

        Returns:
            True when a supported rule marks the value tainted; False for other shapes or unmarked values.
        """
        if isinstance(expr, ast.Name | ast.Attribute | ast.Subscript):
            return self._is_primitive_tainted(expr, tainted)
        if isinstance(expr, ast.BinOp | ast.BoolOp | ast.JoinedStr | ast.FormattedValue | ast.IfExp):
            return self._is_compound_tainted(expr, tainted)
        if isinstance(expr, ast.Call):
            return self._is_call_tainted(expr, tainted)
        # Awaiting a request read, such as Starlette's request.body(), yields the same user-chosen bytes, and so does unpacking.
        if isinstance(expr, ast.Await | ast.Starred):
            return self._is_tainted(expr.value, tainted)
        return False

    def _is_primitive_tainted(
        self,
        expr: ast.Name | ast.Attribute | ast.Subscript,
        tainted: set[str],
    ) -> bool:
        """Check taint on names, attribute receivers and subscript components.

        Recognized request attributes supply taint even when their receiver name is not in the current set.

        Args:
            expr: Name, attribute or subscript whose supported source and component rules are checked.
            tainted: Current tainted names used when checking the expression and its components.

        Returns:
            True for a marked name, recognized request source or propagated component; False otherwise.
        """
        if isinstance(expr, ast.Name):
            return expr.id in tainted and expr.id not in self._checked
        if isinstance(expr, ast.Attribute):
            if expr.attr in self._sanitisers:
                return False
            if expr.attr == "name" and self._has_clean_upload_names and self._has_clean_name(expr.value, tainted):
                return False
            if _is_request_source(expr, self._imported_modules):
                return True
            return self._is_tainted(expr.value, tainted)
        return self._is_tainted(expr.value, tainted) or self._is_tainted(expr.slice, tainted)

    def _is_compound_tainted(
        self,
        expr: ast.BinOp | ast.BoolOp | ast.JoinedStr | ast.FormattedValue | ast.IfExp,
        tainted: set[str],
    ) -> bool:
        """Propagate taint through addition, percent operations, path division, fallbacks, f-strings and conditional expressions.

        Conditional expressions use their result branches rather than their condition to determine value taint.

        Args:
            expr: Binary, boolean, joined-string, formatted-value or conditional expression to classify.
            tainted: Current tainted names used while classifying the supported value components.

        Returns:
            True when a supported value component is tainted; False for other binary operators or untainted components.
        """
        if isinstance(expr, ast.BinOp):
            # Text cannot be divided, so a slash next to request data joins a path.
            if not isinstance(expr.op, ast.Add | ast.Mod | ast.Div):
                return False
            if self._is_tainted(expr.left, tainted) or self._is_tainted(expr.right, tainted):
                return True
            return self._chooses_host(expr, tainted)
        if isinstance(expr, ast.BoolOp):
            # `value or default` can be either one, while `value and other` only passes on the last part or an empty value.
            return any(self._is_tainted(value, tainted) for value in (expr.values if isinstance(expr.op, ast.Or) else expr.values[-1:]))
        if isinstance(expr, ast.JoinedStr):
            return any(self._is_tainted(value, tainted) for value in expr.values) or self._chooses_host(expr, tainted)
        if isinstance(expr, ast.FormattedValue):
            return self._is_tainted(expr.value, tainted)
        return self._is_tainted(expr.body, tainted) or self._is_tainted(expr.orelse, tainted)

    def _chooses_host(self, address: ast.expr, tainted: set[str]) -> bool:
        """Find a request value that is the whole host of an address, where a check for letters and digits still allows ``localhost``.

        Args:
            address: F-string, sum, ``%`` expression or ``.format()`` call to read.
            tainted: Current tainted names, including those a check covers.

        Returns:
            True for ``f"http://{host}/"`` with such a name. False for ``f"https://{tenant}.example.com"``, which stays on one domain,
            and for a part of a longer sum.
        """
        # The next part of a sum can finish the host name, as in ``"https://" + tenant + ".example.com"``, so only the whole sum is judged.
        parent = getattr(address, "parent", None)
        if isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Add):
            return False
        parts = [*_text_parts(address), "/"]
        for before, host, after in zip(parts, parts[1:], parts[2:], strict=False):
            match before, host, after:
                case str(scheme), ast.Name(id=name), str(rest):
                    if scheme.endswith("://") and rest[:1] in ("/", ":", "?", "#") and name in tainted & self._words:
                        return True
        return False

    def _is_call_tainted(self, call: ast.Call, tainted_names: set[str]) -> bool:
        """Return whether a supported call exposes user-controlled data.

        Args:
            call: Call from the user's source being evaluated.
            tainted_names: Names currently known as user-controlled; empty means none.

        Returns:
            True when a request accessor, an upload read, a standard base64 decoder, a path join or a format call preserves taint.
            False keeps the call out of findings.
        """
        call_target = call_target_name(call)
        # A named sanitizer wins; None means a dynamic call cannot match the allowlist.
        if call_target is not None and call_target.split(".")[-1] in self._sanitisers:
            return False
        # Supported request accessors reflect user input without opening all unknown calls.
        if self._is_user_request_accessor_tainted(call, tainted_names):
            return True
        qualified = qualified_call_name(call, self._aliases) or call_target
        if qualified in _BASE64_DECODERS:
            return self._decoded_input_tainted(call, tainted_names)
        if qualified in _PATH_JOINS:
            return any(self._is_tainted(arg, tainted_names) for arg in call.args)
        # Users can interpolate request values through the documented string format call.
        if isinstance(call.func, ast.Attribute) and call.func.attr == "format":
            # A tainted template keeps the formatted result user-controlled.
            if self._is_tainted(call.func.value, tainted_names):
                return True
            # Any tainted format argument makes the text shown to the sink user-controlled.
            return any(self._is_tainted(arg, tainted_names) for arg in call.args) or self._chooses_host(call, tainted_names)
        return False

    def _decoded_input_tainted(self, call: ast.Call, tainted_names: set[str]) -> bool:
        """A character check on encoded text cannot establish the characters in its decoded bytes.

        Args:
            call: A standard base64 decoder. Its input may be passed as the keyword s.
            tainted_names: User-controlled bindings at the call site.

        Returns:
            Whether a value determining the decoded bytes still comes from the request.
        """
        checked = self._checked
        self._checked = checked - self._words
        try:
            inputs = [*call.args, *(kw.value for kw in call.keywords if kw.arg in {"s", "altchars", None})]
            return any(self._is_tainted(value, tainted_names) for value in inputs)
        finally:
            self._checked = checked

    def _is_user_request_accessor_tainted(
        self,
        request_accessor_call: ast.Call,
        tainted_names: set[str],
    ) -> bool:
        """Recognise only direct JSON or body reads, or accessors on tainted request data.

        Args:
            request_accessor_call: User call that may read a request value.
            tainted_names: Names already marked as user-controlled. An empty set still allows recognized request sources to qualify.

        Returns:
            True for get_json, get_data or body on a recognized request object, or get, getlist or read on a tainted receiver.
            False leaves the call subject to the other call taint rules.
        """
        # Bare functions have no receiver that can be tied to the user's request data.
        if not isinstance(request_accessor_call.func, ast.Attribute):
            return False
        accessor_method = request_accessor_call.func.attr
        accessor_receiver = request_accessor_call.func.value
        # Users may read the JSON or raw body directly from the recognised request object.
        if accessor_method in _DIRECT_REQUEST_SOURCE_METHODS:
            return _is_request_object(accessor_receiver, self._imported_modules)
        # Methods such as pop fall outside the request accessor rules even when the receiver is tainted.
        if accessor_method not in _REQUEST_ACCESSOR_METHODS:
            return False
        return self._is_tainted(accessor_receiver, tainted_names)


def _lists_parents(allowed: ast.expr) -> bool:
    """Tell whether a value holds the folders above a path, as ``path.parents`` does.

    Args:
        allowed: Right side of an ``in`` condition.

    Returns:
        True for that attribute, also when it is copied into a list, a set or a tuple.
    """
    match allowed:
        case ast.Call(func=ast.Name(id=collection), args=[copied]) if collection in _COLLECTIONS:
            allowed = copied
    return isinstance(allowed, ast.Attribute) and allowed.attr == "parents"


def _names_in_full_path(compared: ast.expr) -> set[str]:
    """List the names whose full path an expression works out and still shows with its folder.

    Args:
        compared: One side of a comparison, or the text whose start is compared.

    Returns:
        Names that the path is made of, as in ``Path(name).resolve().parents``. Empty for a part that a file in any folder can have, as in
        ``Path(name).resolve().suffix``, and when nothing resolves a path.
    """
    parts: list[ast.expr]
    match compared:
        case ast.Call(func=ast.Attribute(attr=resolver)) if resolver in _PATH_RESOLVERS:
            return {part.id for part in walk_subtree(compared) if isinstance(part, ast.Name)}
        case ast.Call(func=ast.Attribute(value=path, attr=method)) if method in _FOLDER_METHODS:
            parts = [path]
        case ast.Call(func=ast.Name(id=called) | ast.Attribute(attr=called), args=parts) if called in _FOLDER_CALLS:
            pass
        case ast.Attribute(value=path, attr=part) if part in _FOLDER_PARTS:
            parts = [path]
        case ast.Subscript(value=ast.Attribute(attr="parents") as path):
            parts = [path]
        case ast.Subscript(value=path, slice=ast.Slice(lower=None | ast.Constant(value=0))):
            parts = [path]
        # ``parts[0]`` is only the ``/`` that every full path starts with. The folder behind it is ``parts[1]``.
        case ast.Subscript(value=ast.Attribute(attr="parts") as path, slice=ast.Constant(value=1)):
            parts = [path]
        case ast.Subscript(value=ast.Call(func=ast.Attribute(value=path, attr=splitter), args=args), slice=ast.Constant(value=0)) if (
            splitter in _SPLITTERS
        ):
            # ``os.path.split(path)`` gets the path as its argument, ``path.rsplit("/", 1)`` in front of the dot.
            parts = [path, *args]
        case ast.NamedExpr(value=path) | ast.Starred(value=path) | ast.FormattedValue(value=path):
            parts = [path]
        case ast.BinOp(left=first, right=second):
            parts = [first, second]
        case ast.List(elts=parts) | ast.Tuple(elts=parts) | ast.Set(elts=parts) | ast.JoinedStr(values=parts):
            pass
        case _:
            return set()
    return {name for part in parts for name in _names_in_full_path(part)}


def _text_parts(text: ast.expr) -> list[str | ast.expr]:
    """Split text into the parts that the source writes out and the values it inserts.

    Args:
        text: F-string, sum, ``%`` expression, ``.format()`` call or any other expression.

    Returns:
        Fixed text as strings and inserted values as expressions, in order. Neighbouring strings are joined and empty ones left out.
    """
    pieces: list[str | ast.expr]
    match text:
        case ast.Constant(value=str(fixed)):
            pieces = [fixed]
        case ast.FormattedValue(value=value):
            pieces = _text_parts(value)
        case ast.JoinedStr(values=values):
            pieces = [piece for value in values for piece in _text_parts(value)]
        case ast.BinOp(left=left, op=ast.Add(), right=right):
            pieces = [*_text_parts(left), *_text_parts(right)]
        case ast.BinOp(left=ast.Constant(value=str(template)), op=ast.Mod(), right=value):
            pieces = _filled_template(_PERCENT_PLACEHOLDER.split(template), [value], text)
        case ast.Call(func=ast.Attribute(value=ast.Constant(value=str(template)), attr="format"), args=values):
            pieces = _filled_template(_BRACE_PLACEHOLDER.split(template), values, text)
        case _:
            return [text]
    joined: list[str | ast.expr] = []
    for piece in pieces:
        last = joined[-1] if joined else None
        if isinstance(piece, str) and isinstance(last, str):
            joined[-1] = last + piece
        elif piece != "":
            joined.append(piece)
    return joined


def _filled_template(split: list[str | None], values: list[ast.expr], unknown: ast.expr) -> list[str | ast.expr]:
    """Put positional values between the fixed parts of a template.

    Args:
        split: Fixed parts of the template, with the name or number of each placeholder between them.
        values: Positional values that the template receives.
        unknown: Expression that stands in for a value which the call does not show by position.

    Returns:
        Fixed parts and inserted values in the order of the finished text.
    """
    parts: list[str | ast.expr] = [split[0] or ""]
    for position, (name, fixed) in enumerate(zip(split[1::2], split[2::2], strict=True)):
        index = int(name) if name and name.isdecimal() else position
        parts.append(values[index] if index < len(values) and (not name or name.isdecimal()) else unknown)
        parts.append(fixed or "")
    return parts


def _compiled_patterns(module: ast.Module) -> dict[str, str]:
    """Read the patterns a file compiles once under a name, such as ``_NAME = re.compile("[a-z]+")``.

    Args:
        module: Parsed file.

    Returns:
        Pattern text by name, for patterns written as a literal at module level.
    """
    found: dict[str, str] = {}
    for stmt in module.body:
        match stmt:
            case ast.Assign(
                targets=[ast.Name(id=name)], value=ast.Call(func=ast.Attribute(attr="compile"), args=[ast.Constant(value=str(pattern)), *_])
            ):
                found[name] = pattern
    return found


def _matches_parent_folder(pattern: str) -> bool:
    """Tell whether a pattern such as ``[a-zA-Z0-9_.-]+`` accepts the text ``..``, which names the folder above.

    Args:
        pattern: Regular expression that has no room for a slash.

    Returns:
        False when it needs another character, as ``[a-z][a-z.]*`` does, or when Python cannot compile it, because then it accepts nothing.
    """
    try:
        return re.fullmatch(pattern, "..") is not None
    except (re.error, OverflowError, RecursionError):
        return False


def _rejects_dots(module: ast.Module, name: str) -> bool:
    """Look for a separate check of a name for dots, such as ``".." in name`` or ``name.startswith(".")``.

    Args:
        module: Parsed file. A check anywhere in it counts.
        name: Name that a pattern has matched.

    Returns:
        True when the file compares the name with ``.`` or ``..``, or asks whether it starts with one of them.
    """
    for node in walk_nodes(module):
        match node:
            case ast.Compare() | ast.Call(func=ast.Attribute(value=ast.Name(), attr="startswith")):
                parts = list(walk_subtree(node))
                is_about_name = any(isinstance(part, ast.Name) and part.id == name for part in parts)
                if is_about_name and any(isinstance(part, ast.Constant) and part.value in (".", "..") for part in parts):
                    return True
    return False


def _also_starts_neighbours(prefix: ast.expr) -> bool:
    """Tell whether a written-out folder lacks its closing slash, so ``/srv/uploads`` also starts ``/srv/uploads-backup``.

    Args:
        prefix: Text, or tuple of texts, that a full path is asked to start with.

    Returns:
        True when any written-out text ends in anything but a slash. A folder held in a name counts as complete.
    """
    prefixes = prefix.elts if isinstance(prefix, ast.Tuple) else [prefix]
    texts = [part.value for part in prefixes if isinstance(part, ast.Constant) and isinstance(part.value, str | bytes)]
    return any(text[-1:] not in ("/", "\\", b"/", b"\\") for text in texts)


def _leaves(block: list[ast.stmt], within_loop: bool = False) -> bool:
    """Tell whether running a block always ends the function, so nothing after it sees the block's names.

    Args:
        block: Statement list of a branch or handler; empty when the branch does not exist.
        within_loop: Count ``continue`` and ``break`` too, which skip the rest of the enclosing block.

    Returns:
        True when the block's last statement returns, raises or calls ``abort`` or ``exit``.
    """
    last = block[-1] if block else None
    if isinstance(last, ast.Expr) and isinstance(last.value, ast.Call):
        return call_target_name(last.value) in _LEAVING_CALLS
    return isinstance(last, ast.Return | ast.Raise) or within_loop and isinstance(last, ast.Continue | ast.Break)


def _is_request_source(
    request_attribute: ast.Attribute,
    imported_modules: frozenset[str],
) -> bool:
    """Return whether an attribute is one of the finite request data sources.

    Args:
        request_attribute: Attribute expression checked for a listed source name and a recognized request receiver.
        imported_modules: Names bound by an import in the same file.

    Returns:
        True for a supported source on a recognized request receiver; false leaves other taint propagation to the caller.
    """
    # Unlisted attributes add no request-source taint; their receiver may still carry taint.
    if request_attribute.attr not in _REQUEST_ATTRS:
        return False
    return _is_request_object(request_attribute.value, imported_modules)


def _is_request_object(request_receiver: ast.expr, imported_modules: frozenset[str]) -> bool:
    """Recognize receiver spellings that taint analysis treats as request objects.

    Args:
        request_receiver: Receiver before a request attribute or direct method.
        imported_modules: Names accepted as the base of a request attribute based solely on the file's import spellings.

    Returns:
        True for request, self.request or a request attribute on an import-bound name. False for other receiver shapes.
    """
    # The bare name request qualifies even when the file has no matching import.
    if isinstance(request_receiver, ast.Name):
        return request_receiver.id == "request"
    if not isinstance(request_receiver, ast.Attribute) or request_receiver.attr != "request":
        return False
    if not isinstance(request_receiver.value, ast.Name):
        return False
    # Class-based handlers can expose the same user request as self.request.
    if request_receiver.value.id == "self":
        return True
    # Import-bound receivers qualify by spelling; this does not establish their runtime framework identity.
    return request_receiver.value.id in imported_modules


def _names_from_target(target: ast.expr) -> set[str]:
    """Collect assigned names from direct names and nested tuple or list targets.

    Args:
        target: Assignment target recursively inspected through tuple and list elements.

    Returns:
        Supported target names, or an empty set for attributes, subscripts, starred targets and other shapes.
    """
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, ast.Tuple | ast.List):
        names: set[str] = set()
        for elt in target.elts:
            names.update(_names_from_target(elt))
        return names
    return set()


def _fastapi_param_sources(function: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Find parameters whose annotations or defaults match supported FastAPI source spellings.

    Args:
        function: Function definition whose parameters to inspect.

    Returns:
        Recognized positional-only, positional and keyword-only parameter names; empty when none match. Variadic parameters are ignored.
    """
    names: set[str] = set()
    for arg in (*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs):
        if _is_fastapi_source_annotation(arg.annotation):
            names.add(arg.arg)
    positional_args = list(function.args.posonlyargs) + list(function.args.args)
    if function.args.defaults:
        offset = len(positional_args) - len(function.args.defaults)
        for arg, default in zip(positional_args[offset:], function.args.defaults, strict=True):
            if _is_fastapi_source_default(default):
                names.add(arg.arg)
    for kw_arg, kw_default in zip(function.args.kwonlyargs, function.args.kw_defaults, strict=True):
        if kw_default is None:
            continue
        if _is_fastapi_source_default(kw_default):
            names.add(kw_arg.arg)
    return names


def _is_fastapi_source_annotation(annotation: ast.expr | None) -> bool:
    """Recognize supported request-source spellings in parameter annotations.

    Args:
        annotation: Optional annotation checked as a recognized bare name or supported subscript payload.

    Returns:
        True when supported annotation syntax matches; False for None or other shapes, without resolving imports.
    """
    if annotation is None:
        return False
    if isinstance(annotation, ast.Name):
        return annotation.id in _FASTAPI_PARAM_SOURCES
    if isinstance(annotation, ast.Subscript):
        return _has_fastapi_source_in_subscript(annotation)
    return False


def _has_fastapi_source_in_subscript(node: ast.Subscript) -> bool:
    """Look for a recognized request-source marker in a subscript payload.

    Args:
        node: Annotation subscript whose single payload or tuple items are checked without interpreting its outer name.

    Returns:
        True when a supported payload item matches; False when no item qualifies.
    """
    payload = node.slice
    if isinstance(payload, ast.Tuple):
        return any(_is_fastapi_source_subscript_inner(elt) for elt in payload.elts)
    return _is_fastapi_source_subscript_inner(payload)


def _is_fastapi_source_subscript_inner(node: ast.expr) -> bool:
    """Recognize a request-source name or call in an annotation subscript payload.

    Args:
        node: Payload item checked by its bare name or terminal call spelling without resolving bindings.

    Returns:
        True for a recognized source spelling; False for other names or expression shapes.
    """
    if isinstance(node, ast.Name):
        return node.id in _FASTAPI_PARAM_SOURCES
    if isinstance(node, ast.Call):
        target = call_target_name(node)
        return target is not None and target.split(".")[-1] in _FASTAPI_PARAM_SOURCES
    return False


def _is_fastapi_source_default(default: ast.expr | None) -> bool:
    """Recognize a request-source call used as a parameter default.

    Args:
        default: Optional default checked for a call with a recognized terminal name.

    Returns:
        True when the default call spelling matches; False for None or unsupported expressions, without resolving imports.
    """
    if default is None or not isinstance(default, ast.Call):
        return False
    target = call_target_name(default)
    return target is not None and target.split(".")[-1] in _FASTAPI_PARAM_SOURCES
