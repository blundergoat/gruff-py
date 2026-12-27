---
category: rules
last_reviewed: 2026-12-25
---

## Footgun: `RuleDefinition.description` is a short label, not sentence-level prose

**Status:** active | **Created:** 2026-05-27 | **Evidence:** ACTUAL_MEASURED

`RuleDefinition.description` (`src/gruffpy/rule/definition.py`, search:
`description: str = ""`) carries a 9-38 character label across the 115-rule
catalogue (mean 21 chars). Real values look like `"Cognitive complexity"`,
`"Halstead volume"`, `"Nesting depth"` - essentially the rule name with
sentence case, not prose. The `get_description()` fallback to `self.name`
reinforces the label intent (`src/gruffpy/rule/definition.py`, search:
`def get_description`). Designing any feature that wants per-rule sentence
prose (a description column in `summary --group-by=rule`, a Markdown
catalogue entry, a `list-rules` detail view paragraph) against
`definition.description` produces output that mostly duplicates the rule id
("`complexity.npath`  Cognitive complexity"). Hit twice in 2026-05-27 -
once while scoping M03's summary grouping (rejected the description column
on this basis) and once while scoping M04's explain mode (which uses
`RuleDocs.rationale` instead).

When a feature wants per-rule sentence prose, source it from `RuleDocs`
(`src/gruffpy/rule/catalog_docs.py`, search: `class RuleDocs`; moved out of
`catalog.py` 2026-06-13 for the file-length rule, re-exported from
`gruffpy.rule.catalog`) - specifically
`rationale`, `fix_guidance`, `bad_example`, `good_example`, or
`confidence_rationale`. `RuleDocs` carries the curated and auto-generated
prose; `RuleDefinition` carries hot-path data that travels with every
`Finding`. The split is deliberate. If you genuinely need a new short
label on `RuleDefinition`, name the new field for the constraint rather
than reusing `description` - the existing field's contract is "short
display label."

## Footgun: per-function rules that bare-`ast.walk` a function descend into nested scopes

**Status:** active | **Created:** 2026-06-13 | **Evidence:** OBSERVED

A per-function rule that calls `ast.walk(function)` to collect call sites,
assignments, or guards visits nested `def` / `class` / `lambda` bodies too.
Because the rule's top-level pass also analyses each nested function in its own
right, the same conversion/scan is emitted from both the enclosing and the
nested scope (a duplicate finding at one line), and outer-scope evidence
(isnumeric guards, defensive signatures, float sources) wrongly applies to
inner-scope code. PR #8 hit this in both new correctness rules: two stacked
all-untyped functions where the inner did `number = float(y); int(number)`
flagged the inner conversion twice, and a free-text scan inside a nested
function was attributed to the outer scope as well.

When a rule's unit of analysis is a single lexical scope, walk it with the
scope-limited helpers, never bare `ast.walk(function)`: cross-pillar rules use
`gruffpy.rule._ast_scope` (`walk_function_scope` for a function root,
`walk_statement_scope` for a statement that may itself be a nested `def`);
complexity rules already have `gruffpy.rule.complexity._walks`
(`body_nodes`, search: `without descending into nested scopes`). The trap is
recurring - `_walks.py` exists for exactly this reason, and the correctness
rules re-introduced it. Fixed sites:
`src/gruffpy/rule/correctness/substring_vocabulary_match_rule.py` (search: `_scan_function`)
together with its `_parameter_text_sources`, and
`src/gruffpy/rule/correctness/unsafe_numeric_coercion_rule.py` (search: `_coercion_calls`)
together with its `_float_assignment_sources` and `_isfinite_argument_names`.

## Footgun: `dead-code.exported-but-unreferenced` flags `__all__` exports by design - the library noise is not a bug

**Status:** active | **Created:** 2026-06-14 | **Evidence:** OBSERVED

`dead-code.exported-but-unreferenced`
(`src/gruffpy/rule/dead_code/exported_but_unreferenced_rule.py`) deliberately
counts `__all__` membership and bare re-export imports as NON-use: a public
symbol re-exported through a package `__init__` and listed in `__all__` but never
called anywhere in the project IS flagged. That is the rule's whole point -
"export is not use," export plumbing keeps a dead symbol looking alive. On a
full-project scan of a LIBRARY it therefore fires across the public API: a
2026-06-14 scan of the `supervision` corpus flagged 18 intentional public
symbols (`DetectionsSmoother`, `draw_line`, `IconAnnotator`, ...) whose only
in-repo references were the `__init__` re-export, the `__all__` entry, and
docstring examples.

This reads like a false-positive flood, and the obvious "fix" - exempt
`__all__`-listed symbols - is WRONG: it guts the rule and breaks its canonical
test (`tests/unit/rule/dead_code/test_exported_but_unreferenced_rule.py`,
search: `test_dead_export_in_all_plus_reexport_fires`), which asserts an
`__all__` + re-export + uncalled symbol fires. The rule is app-oriented by
design; the library escape hatch is config (`allowlists.deadCode`,
`entryPointPatterns`), not a detection change. Before "fixing" apparent FPs in an
advisory rule, grep its tests for one that asserts the exact behaviour.

## Footgun: rules that read `x in y` as substring containment false-positive on collection-typed `y`

**Status:** active | **Created:** 2026-06-14 | **Evidence:** OBSERVED

`in` is overloaded: `term in text` is substring containment for a `str`, but
membership for a `dict` / `set` / `list` / `Mapping`. A rule that matches the
`x in y` AST shape and assumes substring semantics fires on intentional
key/element membership. `correctness.substring-vocabulary-match` hit this on a
2026-06-14 corpus scan: `any(k in tool_input for k in VOCAB)` with
`tool_input: dict[str, Any]` was flagged as substring routing only because the
name carried the `input` free-text token - it is dict-key membership, not
copy routing.

When a rule interprets a containment or comparison operator semantically, gate
on the operand's TYPE, not just its name. The fix,
`src/gruffpy/rule/correctness/substring_vocabulary_match_rule.py` (search: `_is_collection_annotated`)
with its `_COLLECTION_ANNOTATIONS` set, excludes parameters whose
annotation head is a known non-`str` collection; `_annotation_head_names` (same
file) unwraps `dict[..]`, `typing.Dict`, and `X | None` to the head type.

## Footgun: parent-walk exemptions must confirm the node is in the `if`/`try` *body*, not its `else`/`finally`

**Status:** active | **Created:** 2026-06-14 | **Evidence:** OBSERVED

A rule that exempts or protects a node by walking up to an enclosing guard (an
`if __name__ == "__main__":`, or a `try` with a matching handler) must verify
the node sits in that block's `body`, not its `else` / `finally` / `orelse`.
Those branches run in a different context: a `try`'s handlers never see
exceptions raised from its `else`/`finally`, and a `__main__` guard's `else`
runs exactly when the module is *imported* - the opposite of the entry-point
case the exemption is for. Walking to the enclosing node and returning early
ignores which branch the node is in, so the exemption over-applies.

This bit two rules the same way: `src/gruffpy/rule/correctness/unsafe_numeric_coercion_rule.py` (search: `_is_protected_by_try`)
suppressed conversions in a try's `else`/`finally`, and
`src/gruffpy/rule/design/runtime_sys_path_mutation_rule.py` (search: `_main_guard_branch`)
exempted `sys.path` mutations in a main guard's `else`. The fix in both threads
the child down the parent walk and checks `child in current.body` before
treating the ancestor as exempting; `_main_guard_branch` returns `"body"` or
`"else"` so the caller can tell the two apart.

## Footgun: exemption / safe-guard matchers recognize only the canonical spelling and miss equivalent variants

**Status:** active | **Created:** 2026-06-14 | **Evidence:** ACTUAL_MEASURED
**Incident count:** 7 | **Latest occurrence:** 2026-12-10
**Decision changed:** Resolve import aliases and equivalent syntax at the file
boundary before classifying individual nodes.

When a rule keys on a syntactic shape to exempt a node or treat a guard as safe,
it tends to match only the simplest spelling and miss equivalent ones. The
result can be a false positive when an unrecognised safe form fires, or a false
negative when an unsafe variant bypasses detection.

PR #8's rules hit this five times: `_is_main_guard`
(`runtime_sys_path_mutation_rule.py`) matched `__name__ == "__main__"` but not
the compound `... and __package__ is None` (`ast.BoolOp`);
`_annotation_head_names` (`substring_vocabulary_match_rule.py`) matched
`dict[..]` and `X | None` but not `Optional[list]` or `Union[..., dict]`; the
`isdigit()` guard (`unsafe_numeric_coercion_rule.py`, search:
`_ascii_guarded_names`) ignored an `and x.isascii()` modifier that makes the
conversion safe; `_is_test_unit` (`exported_but_unreferenced_rule.py`) matched
the `test_` prefix but not the `*_test.py` suffix; and `_names_in_expression`
(same file) collected `Name` nodes from a quoted annotation but not `Attribute`
names, dropping `"models.Payload"`'s `Payload`.

The sixth incident was measured on 2026-08-11.
`test-quality.no-assertions` recognised `pytest.raises(...)` but not
`from pytest import raises`, a renamed direct import, or
`import pytest as pt; pt.raises(...)`. The pytest corpus contained two false
findings from the direct-import form.
`src/gruffpy/rule/test_quality/no_assertions_rule.py` (search:
`_imported_pytest_assertion_callees`) now resolves supported helper bindings
once per source file before it inspects test functions.

The seventh incident was found in review on 2026-12-10. The shared taint helper
kept request data through `base64.b64decode` but not through
`from base64 import b64decode` or `import base64 as b`, so
`pickle.loads(b64decode(request.form[...]))` stopped reporting. This time the
miss was a false negative on an unsafe load.
`src/gruffpy/rule/security/_security_taint_helper.py` (search:
`_BASE64_DECODERS`) now resolves those bindings once per file.

The eighth incident was the other way round, found by the integration tests on
2026-12-25 before the change was applied. Three security rules had learned to
follow imports and then missed `requests.get(..., verify=False)`,
`tempfile.mktemp()` and `ssl.PROTOCOL_TLSv1` in a file without the import line.
The written-out name must keep counting beside the imported one.

When matching a shape for an exemption or safe guard, enumerate equivalent
spellings up front: aliases, direct imports and the written-out name without an
import, Boolean conjunctions,
`Optional`/`Union` wrappers, prefix and suffix filename conventions, attribute
and bare-name references, and modifier predicates that change safety. Add one
focused fixture for each supported spelling and rerun the real source that
exposed the gap.

## Footgun: flow-state walkers dispatch on statement type and silently skip whole node classes

**Status:** active | **Created:** 2026-08-10 | **Evidence:** OBSERVED

A walker that advances analysis state through an `isinstance` chain handles only
the node classes it names. Any statement type missing from the chain falls
through to the generic expression recorder, which snapshots children against the
pre-statement state and never applies their bindings. The failure is
two-directional and silent: a proved value assigned inside the skipped statement
reads as raw, and a rebinding that should destroy trust stays invisible.

`MarkdownSanitizerProvenance._scan_control_statement`
(`src/gruffpy/rule/security/_markdown_sanitizer_provenance.py` at `1f02afe`, search:
`def _scan_control_statement`) named `If`, `For`, `While`, `With`, and `Try` but
omitted `ast.Match` and `ast.TryStar`. A sanitizer rebound inside a `case` body
stayed trusted, so `security.unsanitized-markdown-interpolation` suppressed the
finding for a defeated helper. Ruff, mypy, and the full pytest run stayed green
throughout, because no fixture used either statement form. ADR-029 retired that
rule in 0.6.0 (`7f146cc`).

The same trap applies to any live dispatcher that decides which statement
bodies to inspect. The class-body allowlist in
`src/gruffpy/rule/test_quality/static_analysis_redundant_test_rule.py`
(search: `def _is_compound_statement`) names `ast.AsyncFor`, `ast.AsyncWith`,
`ast.TryStar`, and `ast.Match` beside their siblings, so a member rebound
inside any compound body is treated as ambiguous.

`ast.TryStar` is the specific language trap: `except*` parses to a distinct node
class that is not a subclass of `ast.Try`, so `isinstance(node, ast.Try)`
excludes it. `ast.AsyncFor` and `ast.AsyncWith` behave the same way against their
synchronous counterparts.

Mitigation: when adding or extending a statement dispatcher, enumerate every
statement type that binds a name or branches control flow, and add `match` and
`except*` fixtures beside the `if` and `try` ones. The retired rule's regression
coverage lived in
`tests/unit/rule/security/test_unsanitized_markdown_interpolation_rule.py` at `1f02afe`,
search: `test_match_case_rebinding_a_sanitizer_removes_its_proof`.

## Footgun: dropping a `global`/`nonlocal` store silently makes a name immortal

**Status:** active | **Created:** 2026-08-16 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** In a scope-walking name resolver, record a
`global`/`nonlocal` store in the scope that wrote it and teach the resolver the
name is not local; never skip the store at index time.
**Trigger phase:** ACT

A resolver that walks scopes outward decides two things per name: which scope
owns it, and which store was last before the load. `global`/`nonlocal` splits
those two answers apart - the owning scope is outer, but the ordering evidence
lives in the inner body. Code that handles the split by skipping the store
keeps only the outer answer, so every later load in that body resolves to the
outer import as if the store never ran.

`_build_binding_events` (`src/gruffpy/rule/dead_code/private_function_liveness.py` at `4a6eb32`,
search: `def _build_binding_events`; the module was removed with the rule in 0.6.0, `.goat-flow/learning-loop/decisions/ADR-029-rules-wrong-more-often-than-right-are-retired.md` (search: "dead-code.unused-private-function")) did exactly that: a `continue` dropped any
store whose name appeared in `_externally_declared_names`. Four shapes of
`dead-code.unused-private-function` finding went missing, measured against the
registry path - `global` then store then load in one function; the same at
module scope; `nonlocal` against an import in an enclosing function; and `del`
through a `global`. Ruff, mypy, and 3193 pytest cases stayed green throughout,
because the one regression test in the file pinned only the load-before-store
ordering.

The inverse fix is equally wrong and does not announce itself either. Routing
the store to the outer scope as an ordinary event makes a module-level load
resolve against a store written inside a function that may never be called, so
a genuinely used producer gets deletion advice. Source position is not
execution order across a scope boundary. The shape to keep working is a
`global` store inside a function defined *above* a module-level load of the
same name.

Mitigation: record the store in the declaring scope, and give the resolver the
declared-name map so a load with no store ordered before it keeps walking
outward instead of reading the name as a local
(`_active_binding` at `4a6eb32`, search: `def _active_binding`; live scope-declaration check in `src/gruffpy/rule/security/ssrf_rule.py` (search: "def _has_external_binding_declaration")). Cover both directions -
loads the store precedes, and loads it cannot be ordered against. Live `global`
order-preservation coverage sits in `tests/unit/rule/security/test_ssrf_rule.py` (search: "def test_later_non_retroactive_rebinding_keeps_earlier_supported_call"); the retired dead-code regression
coverage lived in
`tests/unit/rule/dead_code/test_unused_private_function_rule.py` at `4a6eb32` (search:
`test_project_global_store_before_a_later_load_hides_the_import` and
`test_project_global_store_does_not_reach_a_module_level_load`).

## Footgun: Separate test-path checks disagree across rules

**Status:** active | **Created:** 2026-11-25 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Open each rule's own test-path check before assuming test files are skipped consistently across `test/`, `testing/test_*.py`, `*_test.py`, or `conftest.py`.
**Trigger phase:** READ
**Caught at:** VERIFY
**hallucination-risk:** high

**Prevention:** Call one of the two shared checks instead of copying one into a rule. Exercise `tests/`, singular `test/`, `testing/test_*.py`, `*_test.py`, `conftest.py` and `examples/` in focused fixtures whenever changing test-path logic.

The two shared checks differ on purpose:

- `src/gruffpy/rule/docs/_helpers.py` (search: `def is_test_file`) matches `test`, `tests` and `testing` folders, and `test_*.py` or `*_test.py` files at any depth. The documentation, naming, size and `waste.empty-function` rules use it.
- `src/gruffpy/suppression/sensitive_exclusion_filter.py` (search: `def is_built_in_test_path`) is the family contract's class. It also matches `examples/` and `fixtures/`, but not a `testing/` folder. The security and sensitive-data rules use it, and so does `complexity.cyclomatic`.

Four rules still have a check of their own. `src/gruffpy/rule/naming/test_naming_consistency_rule.py` (search: `def _is_test_file`) and `src/gruffpy/rule/dead_code/exported_but_unreferenced_rule.py` (search: `def _is_test_unit`) accept no folder name but `tests`. `src/gruffpy/rule/test_quality/setup_bloat_rule.py` (search: `def _is_test_setup_path`) adds `conftest.py`, and `src/gruffpy/rule/test_quality/no_assertions_rule.py` (search: `_DEFAULT_PYTHON_FILES`) follows pytest's own file patterns.

Copies drift. Commit `e18f596` widened `is_test_file` on 2026-11-26, but three rules kept their private copies. Measured on 2026-12-24 on 12 external projects, `naming.short-variable` and `naming.abbreviation` reported 917 names in test code that the documentation rules already recognised, 910 of them in the `testing/` folders of pytest and sqlalchemy. The three copies are gone.

## Footgun: Banded rules must not interpolate `threshold_match.severity` into finding messages

**Status:** active | **Created:** 2026-11-25 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Phrase two-band rule messages around the numeric limit (`above the limit of <N>`) instead of `threshold_match.severity.value`, so lower-band advisory findings never claim they crossed an error threshold and crossing bands preserves `stableIdentity`.
**Trigger phase:** ACT
**Caught at:** VERIFY

**Prevention:** In any rule routing severity through `banded_severity` (`src/gruffpy/rule/size/_band.py`, search: `def banded_severity`), write `above the limit of <N>` in `Finding.message` rather than copying `above the {threshold_match.severity.value} threshold of` from non-banded rules such as `src/gruffpy/rule/size/average_function_length_rule.py` (search: `high_value_threshold_match`). Verify both lower-band and upper-band wording in `tests/unit/rule/size/test_limit_band.py` (search: `def test_each_rule_just_over_its_limit_reports_the_lower_band_notice`).

`threshold_match.severity` always holds the configured upper-band severity (`error` or `warning`), even when `banded_severity` demotes a `1.0x`-to-`1.5x` breach to `Severity.ADVISORY`. Interpolating `threshold_match.severity.value` caused lower-band advisory findings on `complexity.cognitive` and the six banded `size.*` rules to print `"above the error threshold of 30"` while reporting severity `advisory` (observed on `healthkit` and fixed across all nine banded rules in 0.6.0).

## Footgun: Prose `#` comments mentioning `gruff:` trigger `suppression-parse-error` (exit 2)

**Status:** active | **Created:** 2026-11-25 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Never write `gruff:` inside an ordinary explanatory `#` comment in `src/` or `tests/`; describe gruff suppressions in plain prose without the colon or keep examples inside docstrings.
**Trigger phase:** ACT
**Caught at:** VERIFY

**Prevention:** Before committing inline comments in Python files, avoid the literal substring `gruff:` (case-insensitive) anywhere in a `#` comment unless writing an actual suppression directive. Always run `uv run gruff-py analyse <modified-files> --no-baseline --fail-on advisory` after comment-clarity passes.

`src/gruffpy/suppression/parser.py` (search: `_GRUFF_COMMENT_RE`) matches `\bgruff\s*:\s*(?P<body>.*)` anywhere inside a Python `#` comment token, not only at the start of the comment. Mentioning `` `gruff: disable` `` inside an explanatory comment in `src/gruffpy/rule/docs/ignore_directive_reason_rule.py` triggered `[SUPPRESSION-PARSE-ERROR] Malformed gruff suppression comment.` and exited `2` during dogfood verification on 2026-11-25.

## Footgun: A Visitor That Spends More Frames Per Tree Level Lowers The Safe Parse Depth

**Status:** active | **Created:** 2026-12-03 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** After adding or changing a recursive rule visitor or walker, run `uv run gruff-py analyse` on `x = a` followed by 316 `.b` attributes (tree depth 320) and confirm it reports without a traceback. If it follows names, also run it on two linked names that each hold a sum of 300 texts.
**Trigger phase:** ACT
**Caught at:** VERIFY

`PythonFileParser.parse` in `src/gruffpy/parser/python_parser.py` (search: `MAX_SYNTAX_TREE_DEPTH = 320`) hands rules no tree deeper than 320 levels. The number is measured, not derived. Rule visitors recurse against Python's default 1,000-frame limit: `ast.NodeVisitor` spends two frames per level, and `visit_Attribute` in `src/gruffpy/rule/design/single_implementor_protocol_rule.py` adds a third.

On 2026-12-03, attribute chains overflowed at depth 329 on Python 3.11 and 330 on 3.12, through both `analyse` and `hook`; method chains overflowed at 394, and every other shape tried at 491 or deeper. A visitor that spends four frames per level would overflow near depth 245, below the limit, and an uncaught `RecursionError` would end the whole scan again.

`ast.parse` itself raises `RecursionError` or `MemoryError`, not `SyntaxError`, on very deep input (from a 3,000-term `+` chain on 3.11), so the parser catches both. A rule that calls `ast.parse` on text it extracts, such as a comment or a quoted annotation, must catch them too, as `_has_explanatory_comment` in `src/gruffpy/rule/security/silent_except_rule.py` (search: `except (SyntaxError, RecursionError, MemoryError)`) does.

The depth limit does not protect a walker that follows a name to the value it holds either, because the depths of all those values add up. On 2026-12-27, a name holding a sum of 250 texts, built into a second sum of 250, overflowed `_QuoteReader` in `src/gruffpy/rule/security/shell_injection_rule.py` and ended the whole scan, while the single-expression check above passed. So also test two linked names of 300 parts each. Read long sums in a loop, as `_added_values` in that file does, and catch `RecursionError` around the walk with the answer that keeps the finding (search: `Quotes nested too deeply to follow`).

The depth limit does not protect `ast.unparse`, which spends 5-7 frames per bracket level. The tokenizer allows 200 nested brackets, so a 190-deep dict, only about 195 tree levels, overflowed `ast.unparse` in three rules on 2026-12-03. Wrap every new `ast.unparse` of user code in `except RecursionError`, as `_finding` in `src/gruffpy/rule/test_quality/static_analysis_redundant_test_rule.py` (search: `assertion = ast.get_source_segment`) does.

Regression coverage: `tests/unit/parser/test_python_parser.py` (search: `def test_long_chain_within_the_depth_limit_still_parses`) checks parsing only, not the rules, which is why the manual check above is the decision this entry changes.

## Footgun: `docs.ignore-directive-reason` judges only the first pattern that matches a comment

**Status:** active | **Created:** 2026-12-06 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Add a new ignore-comment pattern at the end of `_DIRECTIVE_PATTERNS`, then compare the rule with and without it on comments that mix the new comment with each existing one before trusting the rule's own tests.
**Trigger phase:** ACT
**Caught at:** VERIFY

`_unexplained_directive` in `src/gruffpy/rule/docs/ignore_directive_reason_rule.py` (search: `for pattern in _DIRECTIVE_PATTERNS`) tries the patterns in tuple order and returns on the first one that matches the comment. It judges that comment's reason and never tries a later pattern, so a pattern's position decides which comment is judged. The one exception is `noqa: E501`, which needs no reason: there the next pattern is tried (search: `_LINE_LENGTH_IGNORE.fullmatch`).

On 2026-12-06 a pattern for ty's ignore comment was first placed after the pyright pattern, ahead of the `pragma: no cover` pattern and the pattern for gruff's own disable comment. A line with an explained ty comment followed by an unexplained `# pragma: no cover` reported the pragma at commit `3b8eaf0` and reported nothing with the new pattern in place. The ty comment matched first, its reason was accepted, and the pragma was never judged. The rule's 24 tests and the full gate passed. Only a run of the rule with and without the pattern on mixed comments showed the lost finding.

With the pattern last, a grid of 5,168 mixed comments lost or changed no existing finding. `tests/unit/rule/docs/test_ignore_directive_reason_rule.py` (search: `def test_unexplained_pragma_after_an_explained_ty_ignore_still_emits`) pins the pragma case.

## Footgun: a rule that parses text can decide differently in a forked worker on Python 3.12

**Status:** active | **Created:** 2026-12-06 | **Evidence:** ACTUAL_MEASURED

On Linux, `RuleRegistry.analyse` runs per-file rules in forked workers (`src/gruffpy/rule/registry.py`, search: `def _analyse_batch`).
The workers raise their recursion limit until a rule has the serial path's Python recursion headroom (search: `def _recursion_headroom`).
CPython 3.12 bounds recursion in C code, such as `ast.parse` building a tree, with a fixed counter that `sys.setrecursionlimit` cannot move.
A worker's stack holds more C-level calls from `multiprocessing`, so it reaches that bound sooner: three nesting levels in the measurements below.
`security.silent-except` parses comment text (`src/gruffpy/rule/security/silent_except_rule.py`, search: `ast.parse(candidate)`) and treats a RecursionError as prose.
A comment of about 9,984 to 9,986 `+a` terms was reported serially and not with workers (measured from the console script: serial 9986, pooled 9983).
The serial bound itself moves with the caller: 9989 under Click's test runner. On Python 3.11 the parse counts against the Python limit, and workers matched exactly.

Do not add a rule that parses unbounded text from a file, such as comments, strings or docstrings, without bounding that text first.
`waste.empty-function` does this: it takes a comment of more than 500 characters for prose (`src/gruffpy/rule/waste/empty_function_rule.py`, search: `_LONGEST_CODE_COMMENT`).
Text inside the parsed tree is safe: the parser's 320-level guard (`src/gruffpy/parser/python_parser.py`, search: `MAX_SYNTAX_TREE_DEPTH = 320`) keeps it far below the bound.

## Footgun: a pattern with neighbouring whitespace matches can stall a scan on a run of spaces

**Status:** active | **Created:** 2026-12-25 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Time every new pattern that reads docstrings or comments on 2,000 spaces before trusting its tests.
**Trigger phase:** ACT
**Caught at:** VERIFY

**Prevention:** Start each part of a pattern with a character that the part before it cannot match, so a run of spaces can be split in only one way.

In `0.8.0`, `_TYPED_SPHINX_PARAM` in `src/gruffpy/rule/docs/_docstring_parser.py` read a Sphinx type with `[ \t]+([^:\n]+?)[ \t]+`. All three parts accept a space. On 2026-12-25 it was still searching after 12 seconds when 2,000 spaces followed `:param`. Two new patterns had a milder form of the same fault, although the full gate passed. The parser now matches the type word by word. That takes no measurable time, and both versions agreed on 5,420 docstrings from 12 external projects.

`tests/unit/rule/docs/test_docstring_parser.py` (search: `def test_many_spaces_after_a_sphinx_field_do_not_stall_the_scan`) covers only the parser's pattern.

## Footgun: one Python file that does not parse makes a full scan partial

**Status:** active | **Created:** 2026-12-25 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Before a rule reports less when `scan_scope` is not `full-project`, scan a project that holds a broken test file, and use `has_unparsed_files` if the findings vanish.
**Trigger phase:** ACT
**Caught at:** VERIFY

`_resolve_scan_scope` in `src/gruffpy/analysis/runner.py` (search: `return "partial-scope" if _has_unparsed_files(units) else scope`) gives a hook run and a full scan with one unparsable file the same label.
On 2026-12-25 `waste.empty-function` was changed to skip methods in partial scans, because a hook cannot see every subclass. All tests passed, but 240 findings vanished from full scans of 8 of 43 public projects. Django and SQLAlchemy keep broken files as test input.
A project rule cannot see the cause itself, because it receives only the files that parsed (`src/gruffpy/rule/registry.py`, search: `def _project_units`).

Regression coverage: `tests/unit/rule/waste/test_empty_class_and_function.py` (search: `def test_partial_scan_leaves_methods_to_the_full_scan`).

## Resolved Entries

## Footgun: `docs.todo-density` scans raw text with no minimum marker floor

**Status:** resolved | **Created:** 2026-11-25 | **Resolved:** 2026-12-25 | **Evidence:** ACTUAL_MEASURED

Resolved in two steps. `0.8.0` counts markers in Python comments only, and the rule now needs three of them (`src/gruffpy/rule/docs/todo_density_rule.py`, search: `_MINIMUM_MARKERS = 3`).

The rule used to search the raw source with no minimum count. A single `TODO` or `BUG` token anywhere in a file shorter than 100 lines exceeded the default limit of 10 per 1,000 lines and emitted an `error`. Measured on 2026-11-25 on external repositories: single-marker files in `django` (`49` lines, density `20.41`; `68` lines, density `14.71`) and `sqlalchemy` (`97` lines, density `10.31`) each triggered a hard `error`.

## Footgun: a weak-key scope cache kept discarded syntax trees alive

**Status:** resolved | **Created:** 2026-12-05 | **Resolved:** 2026-12-05 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** When caching nodes with parent links, verify that the parsed module can be collected after its analysis unit is discarded.

The shared test scope map held function nodes whose parent links reached the module used as its weak key. Running the return-documentation rule alone on one test kept the module alive after garbage collection. Storing the map on the module keeps lookups shared within a scan and lets the cycle be collected. See `scopes_for_unit` in [the scope helper](../../../src/gruffpy/rule/test_quality/_test_quality_node_helper.py) and `test_scope_cache_releases_a_discarded_tree` in [the cache checks](../../../tests/unit/rule/test_quality/test_memoisation_gate.py).

## Footgun: fixed sentinels collide with decoded user literals

**Status:** resolved | **Created:** 2026-07-16 | **Resolved:** 2026-10-17 | **Evidence:** OBSERVED

Resolved by removal: ADR-029 retired `security.unsanitized-markdown-interpolation`
in 0.6.0 (`7f146cc`), deleting the rule and its placeholder code.

Rules that flatten an AST template into text can accidentally use a character
the parser also produces from a user literal. The Markdown interpolation rule
used one NUL character for every dynamic slot; a source escape such as
`"prefix\\x00{label}"` decoded to that same character. Placeholder counts
then exceeded the dynamic-expression list and both f-string and `.format()`
paths raised `IndexError` instead of returning findings.

The repaired implementation chose a NUL run absent from each template's
decoded static text
(`src/gruffpy/rule/security/unsanitized_markdown_interpolation_rule.py` at `1f02afe`,
search: `def _placeholder_absent_from`) and threaded that exact token through
slot matching. The collision controls lived in
`tests/unit/rule/security/test_unsanitized_markdown_interpolation_rule.py` at `1f02afe`,
search: `def test_static_nul_does_not_collide_with_dynamic_slot_placeholders`.

When an analyzer needs an internal marker inside user-derived text, prove the
marker is absent after parsing and decoding, or keep structural components
separate instead of using a fixed sentinel. Test the literal marker itself in
every supported source spelling.

## Footgun: static declaration evidence is not proof of runtime existence

**Status:** resolved | **Created:** 2026-06-04 | **Resolved:** 2026-06-05 | **Evidence:** OBSERVED

Before the 2026-06-05 fix, the
`test-quality.static-analysis-redundant-test` rule treated a name's presence in
the parsed class/module body as proof the member existed on the runtime object,
which false-positived wherever Python rebound that name.
`src/gruffpy/rule/test_quality/static_analysis_redundant_test_rule.py`
(search: `def _build_class_table`) marks a class name ambiguous for module-level
`Import`, `ImportFrom`, `Assign`, `AnnAssign`, module-level `def`/`async def`,
and module-level `Delete`/`AugAssign` targets. It now also marks
`Class.member` writes/deletes ambiguous through `_mark_attribute_rebinding`
(search: `def _mark_attribute_rebinding`), class-body member shadowing through
`_with_ambiguous_member` (search: `def _with_ambiguous_member`), and test-local
bindings through `_local_rebindings` (search: `def _local_rebindings`). The four
original false positives were: `def Alpha()` after `class Alpha`,
`class Inner` then `Inner = 1`, a local `Gamma = ...`, and
`Beta.render = None`.

When writing or porting any rule whose evidence is "symbol declared in source ⇒
member exists at runtime," build the ambiguity/shadowing set over every rebinding
shape, not just module-level `Name` rebinds: import, module-level `def`/`async
def`, `Assign`/`AnnAssign` with a `Name` target, `Assign`/`Delete` with an
`Attribute` target (`Class.member`), in-body rebinds of nested names,
function-local bindings, bindings nested inside class-body or module-scope
compound bodies (`if`/`for`/`while`/`with`/`try`/`match` - you must descend the
bodies, not just inspect the compound node's own targets, which are empty), and
`match` capture patterns (`case Widget:` is a capture that rebinds `Widget`, not
a value match against the class). The 2026-06-09 pass added the last two shapes:
class bodies now descend via `_record_conditional_class_bindings` /
`_is_compound_statement`, and module scope via a `match_case` branch in
`_module_scope_statements` plus `_match_capture_names` (all in
`src/gruffpy/rule/test_quality/static_analysis_redundant_test_rule.py`). Keep
regression tests in
`tests/unit/rule/test_quality/test_static_analysis_redundant_test_rule.py`
(search: `test_module_level_function_rebinding_makes_class_ambiguous`,
search: `test_class_body_conditional_rebinding_makes_member_ambiguous`,
search: `test_match_case_body_rebinding_makes_class_ambiguous`,
search: `test_match_capture_pattern_makes_class_ambiguous`). Prove the guard with
a crafted fixture before trusting it - see `.goat-flow/learning-loop/lessons/rule-verification.md`
(search: `crafted fixture`).
