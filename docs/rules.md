# Rules

gruff-py `0.9.0` registers 93 rules across 10 pillars in `RuleRegistry.defaults()`.

This file is generated from the first-party built-in rule catalog.
Run `uv run python -m gruffpy.command.rule_docs --check docs/rules.md` to verify it.

## Pillar Summary

| Pillar | Rule count | Notes |
|---|---:|---|
| `size` | 7 | File, class, function, parameter, method, and attribute size |
| `complexity` | 3 | Cyclomatic, cognitive, and nesting |
| `correctness` | 2 | Mechanically detectable runtime-defect shapes |
| `dead-code` | 4 | Unused and waste-oriented rules |
| `naming` | 5 | Intent-layer names; PEP 8 case style stays with ruff |
| `documentation` | 11 | Docstring presence and quality, stale docs, TODO density, README presence |
| `security` | 30 | Heuristic AST-level dangerous patterns |
| `sensitive-data` | 9 | Secret, key, PII, and PHI patterns |
| `test-quality` | 20 | Pytest-aware test smells and project config checks |
| `design` | 2 | Project-level abstraction and runtime import-path checks |

## Rule IDs

### Size

- `size.attribute-count`
- `size.average-function-length`
- `size.class-length`
- `size.file-length`
- `size.function-length`
- `size.parameter-count`
- `size.public-method-count`

### Complexity And Maintainability

- `complexity.cognitive`
- `complexity.cyclomatic` (default off)
- `complexity.nesting-depth`

### Correctness

- `correctness.substring-vocabulary-match`
- `correctness.unsafe-numeric-coercion`

### Dead Code And Waste

- `dead-code.exported-but-unreferenced` (default off)
- `dead-code.unused-private-attribute`
- `waste.empty-function`
- `waste.unreachable-code`

### Naming

- `naming.abbreviation`
- `naming.generic-function` (default off)
- `naming.identifier-quality`
- `naming.short-variable`
- `naming.test-naming-consistency`

### Documentation

- `docs.dataclass-attributes`
- `docs.ignore-directive-reason`
- `docs.missing-class-docstring`
- `docs.missing-function-docstring`
- `docs.missing-module-docstring`
- `docs.missing-param-doc`
- `docs.missing-raises-doc`
- `docs.missing-readme`
- `docs.missing-return-doc`
- `docs.stale-param-doc`
- `docs.todo-density`

### Security

- `security.cors-wildcard-with-credentials`
- `security.dependency-git-reference`
- `security.dependency-local-path`
- `security.dependency-url-reference`
- `security.disabled-ssl-verification`
- `security.extract-compact-user-input`
- `security.flask-debug-enabled`
- `security.github-actions-broad-permissions`
- `security.github-actions-pull-request-target`
- `security.github-actions-remote-shell`
- `security.github-actions-unpinned-action`
- `security.hardcoded-bind-all-interfaces`
- `security.hardcoded-framework-secret-key`
- `security.insecure-random`
- `security.insecure-temp-file`
- `security.insecure-tls-protocol`
- `security.jinja2-autoescape-off`
- `security.jwt-verify-bypass`
- `security.paramiko-no-host-key-check`
- `security.path-traversal`
- `security.plaintext-transport-literal`
- `security.shell-injection`
- `security.silent-except`
- `security.ssrf`
- `security.timing-safe-comparison`
- `security.unsafe-pickle`
- `security.unsafe-yaml-load`
- `security.weak-crypto`
- `security.wide-exception-suppression`
- `security.xxe`

### Sensitive Data

- `sensitive-data.api-key-pattern` (default off)
- `sensitive-data.aws-access-key`
- `sensitive-data.database-url-password` (default off)
- `sensitive-data.gcp-service-account-key`
- `sensitive-data.hardcoded-env-value`
- `sensitive-data.jwt-token`
- `sensitive-data.phi-pattern`
- `sensitive-data.private-key`
- `sensitive-data.url-credentials` (default off)

### Test Quality

- `test-quality.discarded-check` (default off)
- `test-quality.empty-parametrize`
- `test-quality.excessive-mocking`
- `test-quality.global-state-mutation`
- `test-quality.loop-assertion-without-message` (default off)
- `test-quality.mock-only-test`
- `test-quality.mocking-domain-object`
- `test-quality.naming-consistency`
- `test-quality.no-assertions` (default off)
- `test-quality.pytest-coverage-source-missing`
- `test-quality.pytest-deprecations-not-fatal`
- `test-quality.pytest-strict-config-missing`
- `test-quality.repeated-structure-missing-parametrize`
- `test-quality.setup-bloat` (default off)
- `test-quality.static-analysis-redundant-test`
- `test-quality.sut-not-called` (default off)
- `test-quality.test-function-too-long` (default off)
- `test-quality.test-longer-than-sut`
- `test-quality.trivial-assertion`
- `test-quality.unused-mock`

### Design

- `design.runtime-sys-path-mutation`
- `design.single-implementor-protocol`

## Rule Details

Each rule detail includes the runtime defaults, documentation metadata, and threshold contract where applicable.

### `complexity.cognitive`

- Name: Cognitive complexity
- Pillar: `complexity`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `complexity.cognitive` protects the complexity pillar by flagging cognitive complexity before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported cognitive complexity directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Config threshold: `threshold` = `30`, `severity` = `error`
- Threshold metadata: `measuredValue`, `threshold`, `thresholdDirection`, `thresholdType`
- Threshold direction: `above`
- Common false-positive shapes:
  - An encoder with early returns or a dispatcher with localized branches can exceed the limit because the rule adds up branch and nesting points across the function.
    Mitigation: Keep guards, branches, and any shared finalization together when a reviewer can already follow each path in place.
  - Branches and loops across a buffered read, an ordered parser, or a section-by-section renderer can exceed the limit even when the stages are visible in execution order.
    Mitigation: Keep buffering and truncation together, and preserve the documented parsing sequence or scorecard section order.
- Bad example: Code that triggers `complexity.cognitive` leaves cognitive complexity unaddressed.
- Good example: Code that satisfies `complexity.cognitive` makes cognitive complexity explicit or simpler.

### `complexity.cyclomatic`

- Name: Cyclomatic complexity
- Pillar: `complexity`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: no
- Rationale: `complexity.cyclomatic` protects the complexity pillar by flagging cyclomatic complexity before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported cyclomatic complexity directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Default-off reason: Opt-in: 26 of 50 judged upper-band findings were worth acting on, below the 0.60 complexity precision floor.
- Config threshold: `threshold` = `20`, `severity` = `error`
- Threshold metadata: `measuredValue`, `threshold`, `thresholdDirection`, `thresholdType`
- Threshold direction: `above`
- Formula provenance: Radon-aligned decision-point counting.
- Bad example: Code that triggers `complexity.cyclomatic` leaves cyclomatic complexity unaddressed.
- Good example: Code that satisfies `complexity.cyclomatic` makes cyclomatic complexity explicit or simpler.

### `complexity.nesting-depth`

- Name: Nesting depth
- Pillar: `complexity`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `complexity.nesting-depth` protects the complexity pillar by flagging nesting depth before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported nesting depth directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Config threshold: `threshold` = `6`, `severity` = `error`
- Threshold metadata: `measuredValue`, `threshold`, `thresholdDirection`, `thresholdType`
- Threshold direction: `above`
- Bad example: Code that triggers `complexity.nesting-depth` leaves nesting depth unaddressed.
- Good example: Code that satisfies `complexity.nesting-depth` makes nesting depth explicit or simpler.

### `correctness.substring-vocabulary-match`

- Name: Substring vocabulary match
- Pillar: `correctness`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: yes
- Rationale: Substring containment over free text matches inside words - a vocabulary holding "fee"/"form"/"file" routed "coffee", "information", and "profile" to wrong deterministic answers in production copy-routing.
- Fix guidance: Tokenise the text and test set membership, or compile a word-boundary regex alternation; both keep the vocabulary but stop mid-word hits.
- Confidence rationale: Medium confidence: the scan shape is exact, but substring intent is legitimate for marker/identifier checks, so the rule fires only on parameter-derived targets whose name carries a free-text token (message, text, query, prompt, ...) and skips phrase-only vocabularies.
- Common false-positive shapes:
  - Free-text-named values where substring matching is the documented intent (profanity stems, language-agnostic fragments).
    Mitigation: Suppress with `# gruff: disable=correctness.substring-vocabulary-match` and the reason, or rename the value to reflect its fragment semantics.
- Bad example: `any(term in message_lower for term in ROUTING_TERMS)`
- Good example: `tokens = set(re.findall(r"\w+", message.lower())); any(term in tokens for term in ROUTING_TERMS)`

### `correctness.unsafe-numeric-coercion`

- Name: Unsafe numeric coercion
- Pillar: `correctness`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `high`
- Default enabled: yes
- Rationale: isnumeric()/isdigit() accept characters int() rejects (superscript "²", fraction "½", Roman numeral "Ⅻ"), so guard-then-convert still crashes on real Unicode input; unchecked int(float(...)) raises on NaN and infinity.
- Fix guidance: Convert inside try/except ValueError (and OverflowError for floats), or gate float conversions with math.isfinite().
- Confidence rationale: High confidence: exact AST shapes (guard and conversion on the same name; float() assignment feeding int()) with try/except and isfinite escapes honoured, and the float variant confined to untyped/object/Any signatures.
- Common false-positive shapes:
  - Input pre-validated upstream to ASCII digits before the guarded conversion.
    Mitigation: Suppress with `# gruff: disable=correctness.unsafe-numeric-coercion` and a reason, or switch the guard to a try/except so the intent is explicit.
- Bad example: `if x.isnumeric():
    count = int(x)`
- Good example: `try:
    count = int(x)
except ValueError:
    count = None`

### `dead-code.exported-but-unreferenced`

- Name: Exported but unreferenced
- Pillar: `dead-code`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: no
- Rationale: Export plumbing makes dead code look alive: a public function listed in __all__ and re-exported through __init__ has reference counters above zero while no call site exists anywhere. Audits that count exports as uses score such code clean.
- Fix guidance: Delete the symbol and its re-exports, or declare the consumer: allowlists.deadCode.symbols for one-offs, entryPointPatterns for registration conventions.
- Confidence rationale: Medium confidence: the reference model is name-based rather than import-resolved (same-name symbols collapse, erring toward false negatives), and the rule only runs on full-project scans - partial scans suppress it entirely per the ADR-025 scope-honesty contract.
- Options: `entryPointPatterns` = `[]`
- Common false-positive shapes:
  - Library/package public API consumed only by external projects, or symbols loaded via entry points and plugin registries the scan cannot see.
    Mitigation: Add the convention to options.entryPointPatterns (fnmatch over the symbol name) or the symbol to allowlists.deadCode.symbols; for whole public-API modules, use allowlists.deadCode.paths.
- Bad example: `def render_legacy(...)` in __all__ and re-exported by __init__.py, with zero call sites in the project.
- Good example: Any load of the name anywhere - call, decorator, base class, getattr string.

### `dead-code.unused-private-attribute`

- Name: Unused private attribute
- Pillar: `dead-code`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `dead-code.unused-private-attribute` protects the dead-code pillar by flagging unused private attribute before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported unused private attribute directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - Reads in compiled code, or through a name built at run time, are invisible to the scan.
    Mitigation: Keep an explicit read when practical, or suppress `dead-code.unused-private-attribute` with a reason at the reviewed declaration.
- Bad example: Code that triggers `dead-code.unused-private-attribute` leaves unused private attribute unaddressed.
- Good example: Code that satisfies `dead-code.unused-private-attribute` makes unused private attribute explicit or simpler.

### `design.runtime-sys-path-mutation`

- Name: Runtime sys.path mutation
- Pillar: `design`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `high`
- Default enabled: yes
- Rationale: sys.path mutation at import time or inside library functions makes imports depend on execution order; insert(0, ...) shadows every later top-level import for the whole process, so one colliding filename in that directory breaks the host application. A standalone script is its own host process, so a mutation at its top level is not reported; one inside a function still is.
- Fix guidance: Package the code (editable install, src layout) or set PYTHONPATH in the runner. A file that is really a standalone script may change sys.path at its top level once it has an `if __name__ == "__main__":` guard or a shebang, or lives under scripts/, bin/ or tools/.
- Confidence rationale: High confidence: the receiver must be the literal sys.path attribute chain, and the top level of a standalone script (a __main__ guard, a shebang, a Sphinx conf.py, a noxfile.py, or a scripts/, bin/ or tools/ directory), test files, and conftest.py are structurally exempt; a mutation inside a function or in a guard's else branch can run on import and still reports.
- Common false-positive shapes:
  - Configuration files that a platform or build tool executes, such as App Engine's appengine_config.py, bootstrapping their import path at top level without a __main__ guard or shebang.
    Mitigation: Suppress with `# gruff: disable=design.runtime-sys-path-mutation` plus the reason.
- Bad example: `sys.path.insert(0, str(Path(__file__).parent))` at the top of an importable library module.
- Good example: `pip install -e .`, so `from app import heuristics` resolves without touching sys.path.

### `design.single-implementor-protocol`

- Name: Single-implementor Protocol/ABC
- Pillar: `design`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: yes
- Rationale: A Protocol or ABC with one concrete implementor adds an abstraction layer reviewers must verify without clear substitution value.
- Fix guidance: Depend on the concrete class, add another real implementor, or keep a clear external abstraction reference through an annotation or value-position check.
- Confidence rationale: Medium confidence: project-scoped AST evidence counts implementors plus annotation and value-position abstraction references.
- Options: `additionalExcludedPaths` = `[]`, `externalProtocolBases` = `['Sized', 'Iterable', 'Iterator', 'Collection', 'Container', 'Sequence', 'Mapping', 'MutableMapping', 'Callable', 'ContextManager', 'AsyncContextManager']`
- Common false-positive shapes:
  - A public Protocol or ABC can have downstream implementations or consumers outside the scanned project while only one local implementation is visible.
    Mitigation: Keep the abstraction when it is an external contract; exclude the reviewed path with `options.additionalExcludedPaths` or suppress the finding with that reason.
- Bad example: `class Renderer(Protocol): ...` with only `class HtmlRenderer(Renderer): ...` and no other `Renderer` usage.
- Good example: `Renderer` used in a factory annotation, registry value, `isinstance`, or `issubclass` check outside the implementor.

### `docs.dataclass-attributes`

- Name: Dataclass attributes
- Pillar: `documentation`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: Public dataclasses often become reporter, config, or API payload contracts; field names alone rarely explain units, nullability, or stability guarantees.
- Fix guidance: Add an `Attributes:` section, Sphinx `:ivar:` entries, a field bullet list, or a comment beside each field to explain the payload.
- Confidence rationale: High confidence: the rule matches public dataclasses at or above the configured field-count threshold and inspects their local docstrings and field comments directly.
- Options: `allow_bullets` = `True`, `min_fields` = `3`, `require_all_fields` = `False`
- Common false-positive shapes:
  - Dataclass fields documented by an inherited schema or external generator are not visible in the class's local docstring.
    Mitigation: Add a local Attributes section, or tune `options.min_fields`, `options.require_all_fields`, and `options.allow_bullets` to match the docs policy.
- Bad example: `@dataclass class Report: findings: tuple[str, ...]; exit_code: int`
- Good example: `Attributes:` section documenting `findings` and `exit_code`.

### `docs.ignore-directive-reason`

- Name: Ignore directive reason
- Pillar: `documentation`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: Suppression comments age badly unless they explain the local compatibility, framework, or test boundary that made the suppression acceptable.
- Fix guidance: Keep the suppression precise and add a short reason after `-`, `--`, or a second `#` comment marker; an issue reference such as `mypy#4125` counts as a reason. A comment directly above the line also counts when it names the checker or what is ignored. `noqa: E501` needs no reason.
- Confidence rationale: High confidence: the rule only matches explicit suppression comment directives parsed from Python comment tokens, and skips a file whose header says it is generated.
- Common false-positive shapes:
  - The comment directly above the suppressed line can give the reason without naming the checker, the ignore or backwards compatibility, and the rule then takes it for a comment about the code.
    Mitigation: Say in that comment what is ignored, or move the reason onto the directive's line after `-`, `--`, or a second `#`.
- Bad example: `import plugin  # noqa`
- Good example: `import plugin  # noqa: F401 - re-exported public API`

### `docs.missing-class-docstring`

- Name: Missing class docstring
- Pillar: `documentation`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: `docs.missing-class-docstring` protects the documentation pillar by flagging missing class docstring before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported missing class docstring directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Options: `class_dataclass_exempt` = `False`
- Bad example: Code that triggers `docs.missing-class-docstring` leaves missing class docstring unaddressed.
- Good example: Code that satisfies `docs.missing-class-docstring` makes missing class docstring explicit or simpler.

### `docs.missing-function-docstring`

- Name: Missing function docstring
- Pillar: `documentation`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: A signature alone can hide what inputs mean and how callers can recognize failure.
- Fix guidance: State the purpose, what each input controls, the result or effect and any exceptions that escape. For tests, explain which regression would cause the test to fail.
- Confidence rationale: High confidence because the declaration has no docstring or the constructor has undocumented inputs. Gruff also reads constructor inputs documented on the class.
- Options: `everyCallable` = `True`
- Bad example: Import lookup in the discarded-check rule

```python
"""Resolve imported calls in test context managers and decorators."""

import ast
from gruffpy.rule.test_quality.no_assertions_rule import _callee_name

def _imported_call(node: ast.expr, imports: dict[str, str]) -> str:
    if not isinstance(node, ast.Call):
        return ""
    root, dot, member = (_callee_name(node) or "").partition(".")
    return imports[root] + dot + member if root in imports else ""
```
- Good example: Import lookup in the discarded-check rule

```python
"""Resolve imported calls in test context managers and decorators."""

import ast
from gruffpy.rule.test_quality.no_assertions_rule import _callee_name

def _imported_call(node: ast.expr, imports: dict[str, str]) -> str:
    """Identify a call through an unambiguous module import.

    Args:
        node: Context manager or decorator expression.
        imports: Local names mapped to imported paths.

    Returns:
        The qualified call target, or an empty string for an unknown binding.
    """
    if not isinstance(node, ast.Call):
        return ""
    root, dot, member = (_callee_name(node) or "").partition(".")
    return imports[root] + dot + member if root in imports else ""
```

### `docs.missing-module-docstring`

- Name: Missing module docstring
- Pillar: `documentation`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `high`
- Default enabled: yes
- Rationale: `docs.missing-module-docstring` protects the documentation pillar by flagging missing module docstring before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported missing module docstring directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Common false-positive shapes:
  - A generated or deliberately single-purpose production module can be documented by its package reference instead of a module docstring.
    Mitigation: Add the local module summary, exclude generated paths from analysis, or suppress the rule for the reviewed module with a reason.
- Bad example: Code that triggers `docs.missing-module-docstring` leaves missing module docstring unaddressed.
- Good example: Code that satisfies `docs.missing-module-docstring` makes missing module docstring explicit or simpler.

### `docs.missing-param-doc`

- Name: Missing parameter documentation
- Pillar: `documentation`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: yes
- Rationale: Both sides of a mapping can have the same type. Reversing the local name and import path breaks the lookup.
- Fix guidance: Name each input and say what it controls. Include limits or empty inputs when they change the outcome. Use Google `Args:`, NumPy `Parameters`, Sphinx `:param name:` or a list of named inputs.
- Confidence rationale: Medium confidence because Gruff matches parameter names to entries. It cannot verify which way a mapping runs.
- Options: `everyCallable` = `True`
- Common false-positive shapes:
  - An override can inherit its parameter contract from a documented interface even though its local docstring has no Args or Parameters section.
    Mitigation: Repeat the parameter contract locally, or suppress the rule on the reviewed override when inherited documentation is the project convention.
- Bad example: Import lookup in the discarded-check rule

```python
"""Resolve imported calls in test context managers and decorators."""

import ast
from gruffpy.rule.test_quality.no_assertions_rule import _callee_name

def _imported_call(node: ast.expr, imports: dict[str, str]) -> str:
    """Identify a call through an unambiguous module import.

    Args:
        node: Context manager or decorator expression.

    Returns:
        The qualified call target, or an empty string for an unknown binding.
    """
    if not isinstance(node, ast.Call):
        return ""
    root, dot, member = (_callee_name(node) or "").partition(".")
    return imports[root] + dot + member if root in imports else ""
```
- Good example: Import lookup in the discarded-check rule

```python
"""Resolve imported calls in test context managers and decorators."""

import ast
from gruffpy.rule.test_quality.no_assertions_rule import _callee_name

def _imported_call(node: ast.expr, imports: dict[str, str]) -> str:
    """Identify a call through an unambiguous module import.

    Args:
        node: Context manager or decorator expression.
        imports: Local names mapped to imported paths.

    Returns:
        The qualified call target, or an empty string for an unknown binding.
    """
    if not isinstance(node, ast.Call):
        return ""
    root, dot, member = (_callee_name(node) or "").partition(".")
    return imports[root] + dot + member if root in imports else ""
```

### `docs.missing-raises-doc`

- Name: Missing raises documentation
- Pillar: `documentation`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `low`
- Default enabled: yes
- Rationale: `docs.missing-raises-doc` protects the documentation pillar by flagging missing raises documentation before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported missing raises documentation directly.
- Confidence rationale: Low confidence: the rule is intentionally conservative and may need tuning.
- Options: `everyCallable` = `True`
- Common false-positive shapes:
  - A wrapper can re-raise an exception whose contract is documented on the interface it implements rather than in its local docstring.
    Mitigation: Add a local Raises section, or suppress the rule on the reviewed wrapper when the inherited exception contract is authoritative.
- Bad example: Code that triggers `docs.missing-raises-doc` leaves missing raises documentation unaddressed.
- Good example: Code that satisfies `docs.missing-raises-doc` makes missing raises documentation explicit or simpler.

### `docs.missing-readme`

- Name: Missing README
- Pillar: `documentation`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `docs.missing-readme` protects the documentation pillar by flagging missing readme before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported missing readme directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - A package can use `docs/index.md` or another generated landing page as its maintained entry point instead of a root README.
    Mitigation: Add a root README that points to the maintained documentation, or disable this rule for the project after documenting the alternate entry point.
- Bad example: Code that triggers `docs.missing-readme` leaves missing readme unaddressed.
- Good example: Code that satisfies `docs.missing-readme` makes missing readme explicit or simpler.

### `docs.missing-return-doc`

- Name: Missing return documentation
- Pillar: `documentation`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: yes
- Rationale: Callers need to recognize a missing result. In this lookup, checking for None would miss the empty string.
- Fix guidance: Explain what callers receive and when, in prose, a `Returns` section or `:returns:`. If normal completion returns None, describe the effect. If the call never returns, explain why. For a method left to subclasses, describe what each implementation must provide.
- Confidence rationale: Medium confidence because Gruff can recognize a result description even when it names the wrong fallback. Check the claim against the code.
- Options: `everyCallable` = `True`
- Common false-positive shapes:
  - An override can inherit its return contract from a documented Protocol or base class while omitting a local result description.
    Mitigation: Repeat the return contract locally, or suppress the rule on the reviewed override when inherited documentation is authoritative.
- Bad example: Import lookup in the discarded-check rule

```python
"""Resolve imported calls in test context managers and decorators."""

import ast
from gruffpy.rule.test_quality.no_assertions_rule import _callee_name

def _imported_call(node: ast.expr, imports: dict[str, str]) -> str:
    """Identify a call through an unambiguous module import.

    Args:
        node: Context manager or decorator expression.
        imports: Local names mapped to imported paths.
    """
    if not isinstance(node, ast.Call):
        return ""
    root, dot, member = (_callee_name(node) or "").partition(".")
    return imports[root] + dot + member if root in imports else ""
```
- Good example: Import lookup in the discarded-check rule

```python
"""Resolve imported calls in test context managers and decorators."""

import ast
from gruffpy.rule.test_quality.no_assertions_rule import _callee_name

def _imported_call(node: ast.expr, imports: dict[str, str]) -> str:
    """Identify a call through an unambiguous module import.

    Args:
        node: Context manager or decorator expression.
        imports: Local names mapped to imported paths.

    Returns:
        The qualified call target, or an empty string for an unknown binding.
    """
    if not isinstance(node, ast.Call):
        return ""
    root, dot, member = (_callee_name(node) or "").partition(".")
    return imports[root] + dot + member if root in imports else ""
```

### `docs.stale-param-doc`

- Name: Stale parameter documentation
- Pillar: `documentation`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `docs.stale-param-doc` protects the documentation pillar by flagging stale parameter documentation before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported stale parameter documentation directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - A wrapper can document an option it reads or forwards through `**kwargs`.
    Mitigation: Check the option against the keyword mapping and the receiving function before removing it.
  - A module function can use `self` or `cls` as an ordinary first parameter.
    Mitigation: Check the enclosing declaration before treating the parameter as a method receiver.
- Bad example: Code that triggers `docs.stale-param-doc` leaves stale parameter documentation unaddressed.
- Good example: Code that satisfies `docs.stale-param-doc` makes stale parameter documentation explicit or simpler.

### `docs.todo-density`

- Name: TODO density
- Pillar: `documentation`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `docs.todo-density` protects the documentation pillar by flagging todo density before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported todo density directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Config threshold: `threshold` = `10`, `severity` = `error`
- Threshold metadata: `measuredValue`, `threshold`, `thresholdDirection`, `thresholdType`
- Threshold direction: `above`
- Common false-positive shapes:
  - A planning or migration module can intentionally carry several tracked TODO markers while the work remains bounded and owned.
    Mitigation: Move the work to the issue tracker or tune this rule's `threshold` and `severity` for the reviewed planning surface.
- Bad example: Code that triggers `docs.todo-density` leaves todo density unaddressed.
- Good example: Code that satisfies `docs.todo-density` makes todo density explicit or simpler.

### `naming.abbreviation`

- Name: Abbreviation
- Pillar: `naming`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: yes
- Rationale: A curated blocklist catches shorthand that makes unfamiliar code harder to verify, while recognizing that abbreviations can be clear vocabulary inside a specific project or framework.
- Fix guidance: Rename unclear shorthand to the full domain term. When a token is intentional project vocabulary, document its meaning and add the exact token to allowlists.acceptedAbbreviations; a configured list replaces the universal seed rather than extending it.
- Confidence rationale: Medium confidence: matches come from a narrow curated token list, but tokens such as ctx, cfg, req, and idx can be idiomatic project vocabulary.
- Common false-positive shapes:
  - A blocked token such as ctx, cfg, req, or idx is established project vocabulary with one documented meaning.
    Mitigation: Add the exact token to allowlists.acceptedAbbreviations with its project meaning; retain any universal seed values the project uses because configured values replace the seed.
- Bad example: `def load_cfg(ctx): ...` uses shorthand without documenting what the configuration or context represents.
- Good example: Use `context`, `config`, `request`, and `index`, or document exact project vocabulary with `acceptedAbbreviations: [ctx, cfg, req, idx]`.

### `naming.generic-function`

- Name: Generic function name
- Pillar: `naming`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: no
- Rationale: `naming.generic-function` protects the naming pillar by flagging generic function name before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported generic function name directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Default-off reason: Opt-in: 28 of 49 judged findings were worth acting on, below the 0.60 naming precision floor. Explicit enablement keeps the required-framework-method exemption; default scans omit this rule's findings.
- Options: `genericFunctions` = `['process', 'handle', 'do', 'run', 'execute', 'perform', 'apply', 'manage', 'operate']`
- Common false-positive shapes:
  - A framework hook or protocol can require a generic function name such as `run` or `handle` even when the implementation has one clear responsibility.
    Mitigation: Remove the required hook name from `options.genericFunctions` or suppress the finding at the reviewed implementation.
- Bad example: Code that triggers `naming.generic-function` leaves generic function name unaddressed.
- Good example: Code that satisfies `naming.generic-function` makes generic function name explicit or simpler.

### `naming.identifier-quality`

- Name: Identifier quality
- Pillar: `naming`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `low`
- Default enabled: yes
- Rationale: Draft names such as temp, foo, and result1 hide the value or role a reviewer must verify; legitimate domain words such as todo do not prove unfinished work from the identifier alone.
- Fix guidance: Rename first-token or numbered placeholders for their concrete role; keep legitimate queue/domain names when they already describe the value.
- Confidence rationale: Low confidence: measured precision fell below 0.70 even on the narrow first-token placeholder families and numbered base-plus-digit shapes, so review findings in context.
- Common false-positive shapes:
  - The rule flags first tokens such as `thing` and `foo` even when the rest of the name describes the value, as in `thing_being_parsed`.
    Mitigation: Rename the identifier to lead with its role, as in `parsed_item_name`.
  - The numbered-name check flags `value1` and `value2` even when the two values are interchangeable.
    Mitigation: Name the role, as in `first_value` and `second_value`.
- Bad example: `temp = load_tasks()` or `result1 = publish()` hides the value's role.
- Good example: `pending_tasks = load_tasks()` is descriptive; `todo = [...]` may be legitimate work-queue vocabulary.

### `naming.short-variable`

- Name: Short variable name
- Pillar: `naming`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `high`
- Default enabled: yes
- Rationale: `naming.short-variable` protects the naming pillar by flagging short variable name before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported short variable name directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Options: `acceptedShortNames` = `['i', 'j', 'k', 'n', 'm', 'x', 'y', 'z', 'e', '_', 'f']`
- Common false-positive shapes:
  - A one-character domain or mathematical symbol can be conventional even when it is not one of the built-in loop, axis, or exception names.
    Mitigation: Add the exact symbol to `options.acceptedShortNames` with the project's convention, or rename it where the short form is not load-bearing.
- Bad example: Code that triggers `naming.short-variable` leaves short variable name unaddressed.
- Good example: Code that satisfies `naming.short-variable` makes short variable name explicit or simpler.

### `naming.test-naming-consistency`

- Name: Test naming consistency
- Pillar: `naming`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `naming.test-naming-consistency` protects the naming pillar by flagging test naming consistency before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported test naming consistency directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - A compatibility or migration test file can intentionally preserve both unittest-style camelCase names and pytest-style snake_case names.
    Mitigation: Finish the rename when compatibility permits, or suppress the file-level advisory with the migration reason.
- Bad example: Code that triggers `naming.test-naming-consistency` leaves test naming consistency unaddressed.
- Good example: Code that satisfies `naming.test-naming-consistency` makes test naming consistency explicit or simpler.

### `security.cors-wildcard-with-credentials`

- Name: CORS wildcard origin with credentials
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.cors-wildcard-with-credentials` protects the security pillar by flagging cors wildcard origin with credentials before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported cors wildcard origin with credentials directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-942', 'CWE-346']`, `owasp` = `['A05:2021-Security Misconfiguration']`, `securitySeverity` = `'high'`
- Bad example: Code that triggers `security.cors-wildcard-with-credentials` leaves cors wildcard origin with credentials unaddressed.
- Good example: Code that satisfies `security.cors-wildcard-with-credentials` makes cors wildcard origin with credentials explicit or simpler.

### `security.dependency-git-reference`

- Name: Dependency installed from Git reference
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.dependency-git-reference` protects the security pillar by flagging dependency installed from git reference before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported dependency installed from git reference directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-829', 'CWE-1357']`, `owasp` = `['A08:2021-Software and Data Integrity Failures']`, `securitySeverity` = `'medium'`
- Bad example: Code that triggers `security.dependency-git-reference` leaves dependency installed from git reference unaddressed.
- Good example: Code that satisfies `security.dependency-git-reference` makes dependency installed from git reference explicit or simpler.

### `security.dependency-local-path`

- Name: Dependency installed from local path
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.dependency-local-path` protects the security pillar by flagging dependency installed from local path before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported dependency installed from local path directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-829']`, `owasp` = `['A08:2025-Software or Data Integrity Failures']`, `securitySeverity` = `'medium'`
- Bad example: Code that triggers `security.dependency-local-path` leaves dependency installed from local path unaddressed.
- Good example: Code that satisfies `security.dependency-local-path` makes dependency installed from local path explicit or simpler.

### `security.dependency-url-reference`

- Name: Dependency installed from direct URL
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.dependency-url-reference` protects the security pillar by flagging dependency installed from direct url before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported dependency installed from direct url directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-494', 'CWE-829']`, `owasp` = `['A08:2025-Software or Data Integrity Failures']`, `securitySeverity` = `'medium'`
- Bad example: Code that triggers `security.dependency-url-reference` leaves dependency installed from direct url unaddressed.
- Good example: Code that satisfies `security.dependency-url-reference` makes dependency installed from direct url explicit or simpler.

### `security.disabled-ssl-verification`

- Name: Disabled SSL verification
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.disabled-ssl-verification` protects the security pillar by flagging disabled ssl verification before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported disabled ssl verification directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-295']`, `owasp` = `['A07:2025-Authentication Failures']`, `securitySeverity` = `'high'`
- Bad example: Code that triggers `security.disabled-ssl-verification` leaves disabled ssl verification unaddressed.
- Good example: Code that satisfies `security.disabled-ssl-verification` makes disabled ssl verification explicit or simpler.

### `security.extract-compact-user-input`

- Name: Splat-unpacked user input
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `security.extract-compact-user-input` protects the security pillar by flagging splat-unpacked user input before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported splat-unpacked user input directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - A request mapping splat can contain only allowlisted keys after validation performed outside the expression this rule sees.
    Mitigation: Copy validated keys into an explicit dictionary before `**` expansion, or suppress the reviewed call with the validation contract.
- Bad example: Code that triggers `security.extract-compact-user-input` leaves splat-unpacked user input unaddressed.
- Good example: Code that satisfies `security.extract-compact-user-input` makes splat-unpacked user input explicit or simpler.

### `security.flask-debug-enabled`

- Name: Flask debug enabled
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.flask-debug-enabled` protects the security pillar by flagging flask debug enabled before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported flask debug enabled directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-489', 'CWE-215']`, `owasp` = `['A05:2021-Security Misconfiguration']`, `securitySeverity` = `'high'`
- Bad example: Code that triggers `security.flask-debug-enabled` leaves flask debug enabled unaddressed.
- Good example: Code that satisfies `security.flask-debug-enabled` makes flask debug enabled explicit or simpler.

### `security.github-actions-broad-permissions`

- Name: Broad GitHub Actions token permissions
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.github-actions-broad-permissions` protects the security pillar by flagging broad github actions token permissions before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported broad github actions token permissions directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-272', 'CWE-732']`, `owasp` = `['A01:2021-Broken Access Control']`, `securitySeverity` = `'medium'`
- Bad example: Code that triggers `security.github-actions-broad-permissions` leaves broad github actions token permissions unaddressed.
- Good example: Code that satisfies `security.github-actions-broad-permissions` makes broad github actions token permissions explicit or simpler.

### `security.github-actions-pull-request-target`

- Name: Risky pull_request_target workflow
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.github-actions-pull-request-target` protects the security pillar by flagging risky pull_request_target workflow before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported risky pull_request_target workflow directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-94', 'CWE-829']`, `owasp` = `['A08:2021-Software and Data Integrity Failures']`, `securitySeverity` = `'high'`
- Bad example: Code that triggers `security.github-actions-pull-request-target` leaves risky pull_request_target workflow unaddressed.
- Good example: Code that satisfies `security.github-actions-pull-request-target` makes risky pull_request_target workflow explicit or simpler.

### `security.github-actions-remote-shell`

- Name: Remote script piped into a shell in CI
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.github-actions-remote-shell` protects the security pillar by flagging remote script piped into a shell in ci before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported remote script piped into a shell in ci directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-494', 'CWE-829']`, `owasp` = `['A08:2025-Software or Data Integrity Failures']`, `securitySeverity` = `'high'`
- Bad example: Code that triggers `security.github-actions-remote-shell` leaves remote script piped into a shell in ci unaddressed.
- Good example: Code that satisfies `security.github-actions-remote-shell` makes remote script piped into a shell in ci explicit or simpler.

### `security.github-actions-unpinned-action`

- Name: Unpinned GitHub Actions reference
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.github-actions-unpinned-action` protects the security pillar by flagging unpinned github actions reference before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported unpinned github actions reference directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-1357', 'CWE-829']`, `owasp` = `['A08:2021-Software and Data Integrity Failures']`, `securitySeverity` = `'medium'`
- Bad example: Code that triggers `security.github-actions-unpinned-action` leaves unpinned github actions reference unaddressed.
- Good example: Code that satisfies `security.github-actions-unpinned-action` makes unpinned github actions reference explicit or simpler.

### `security.hardcoded-bind-all-interfaces`

- Name: Hardcoded bind to all interfaces
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `security.hardcoded-bind-all-interfaces` protects the security pillar by flagging hardcoded bind to all interfaces before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported hardcoded bind to all interfaces directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Security metadata: `cwe` = `['CWE-668']`, `owasp` = `['A01:2025-Broken Access Control']`, `securitySeverity` = `'medium'`
- Common false-positive shapes:
  - A containerized service can deliberately bind to all interfaces while an external network policy prevents public exposure.
    Mitigation: Read the bind address from deployment configuration, or suppress the reviewed literal with the network-boundary reason.
- Bad example: Code that triggers `security.hardcoded-bind-all-interfaces` leaves hardcoded bind to all interfaces unaddressed.
- Good example: Code that satisfies `security.hardcoded-bind-all-interfaces` makes hardcoded bind to all interfaces explicit or simpler.

### `security.hardcoded-framework-secret-key`

- Name: Hardcoded framework SECRET_KEY
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.hardcoded-framework-secret-key` protects the security pillar by flagging hardcoded framework secret_key before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported hardcoded framework secret_key directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-798', 'CWE-321']`, `owasp` = `['A02:2021-Cryptographic Failures']`, `securitySeverity` = `'high'`
- Bad example: Code that triggers `security.hardcoded-framework-secret-key` leaves hardcoded framework secret_key unaddressed.
- Good example: Code that satisfies `security.hardcoded-framework-secret-key` makes hardcoded framework secret_key explicit or simpler.

### `security.insecure-random`

- Name: Insecure random source
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `security.insecure-random` protects the security pillar by flagging insecure random source before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported insecure random source directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - A non-secret simulation value or opaque identifier can use `random` inside a function whose token- or password-like name suggests a security context.
    Mitigation: Use `secrets` when unpredictability matters; otherwise rename the non-security value or suppress the reviewed call with its purpose.
- Bad example: Code that triggers `security.insecure-random` leaves insecure random source unaddressed.
- Good example: Code that satisfies `security.insecure-random` makes insecure random source explicit or simpler.

### `security.insecure-temp-file`

- Name: Insecure temporary file
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `security.insecure-temp-file` protects the security pillar by flagging insecure temporary file before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported insecure temporary file directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Security metadata: `cwe` = `['CWE-377', 'CWE-379']`, `owasp` = `['A01:2025-Broken Access Control']`, `securitySeverity` = `'medium'`
- Common false-positive shapes:
  - A fixed temporary path can be process-private inside an isolated sandbox even though that exclusivity is not visible at the call site.
    Mitigation: Use `mkstemp` or `NamedTemporaryFile`, or suppress the reviewed path with evidence of the containing permission and lifecycle controls.
- Bad example: Code that triggers `security.insecure-temp-file` leaves insecure temporary file unaddressed.
- Good example: Code that satisfies `security.insecure-temp-file` makes insecure temporary file explicit or simpler.

### `security.insecure-tls-protocol`

- Name: Insecure TLS protocol
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.insecure-tls-protocol` protects the security pillar by flagging insecure tls protocol before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported insecure tls protocol directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-326', 'CWE-327']`, `owasp` = `['A04:2025-Cryptographic Failures']`, `securitySeverity` = `'high'`
- Bad example: Code that triggers `security.insecure-tls-protocol` leaves insecure tls protocol unaddressed.
- Good example: Code that satisfies `security.insecure-tls-protocol` makes insecure tls protocol explicit or simpler.

### `security.jinja2-autoescape-off`

- Name: Jinja2 autoescape disabled
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.jinja2-autoescape-off` protects the security pillar by flagging jinja2 autoescape disabled before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported jinja2 autoescape disabled directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-79']`, `owasp` = `['A05:2025-Injection']`, `securitySeverity` = `'high'`
- Bad example: Code that triggers `security.jinja2-autoescape-off` leaves jinja2 autoescape disabled unaddressed.
- Good example: Code that satisfies `security.jinja2-autoescape-off` makes jinja2 autoescape disabled explicit or simpler.

### `security.jwt-verify-bypass`

- Name: JWT signature not verified
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `security.jwt-verify-bypass` protects the security pillar by flagging jwt signature not verified before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported jwt signature not verified directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - A token decoded without verification in one function and verified in another, such as a helper whose caller checks the signature.
    Mitigation: The rule reads one scope at a time, so verify the token in the function that decodes it, or suppress the finding with a reason.
- Bad example: Code that triggers `security.jwt-verify-bypass` leaves jwt signature not verified unaddressed.
- Good example: Code that satisfies `security.jwt-verify-bypass` makes jwt signature not verified explicit or simpler.

### `security.paramiko-no-host-key-check`

- Name: Paramiko accepts unknown host keys
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.paramiko-no-host-key-check` protects the security pillar by flagging paramiko accepts unknown host keys before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported paramiko accepts unknown host keys directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-295', 'CWE-322']`, `owasp` = `['A07:2021-Identification and Authentication Failures']`, `securitySeverity` = `'high'`
- Bad example: Code that triggers `security.paramiko-no-host-key-check` leaves paramiko accepts unknown host keys unaddressed.
- Good example: Code that satisfies `security.paramiko-no-host-key-check` makes paramiko accepts unknown host keys explicit or simpler.

### `security.path-traversal`

- Name: Path traversal
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.path-traversal` protects the security pillar by flagging path traversal before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported path traversal directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-22']`, `owasp` = `['A01:2025-Broken Access Control']`, `securitySeverity` = `'high'`
- Bad example: Code that triggers `security.path-traversal` leaves path traversal unaddressed.
- Good example: Code that satisfies `security.path-traversal` makes path traversal explicit or simpler.

### `security.plaintext-transport-literal`

- Name: Plaintext HTTP endpoint
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `security.plaintext-transport-literal` protects the security pillar by flagging plaintext http endpoint before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported plaintext http endpoint directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - An http:// address on a private network the project controls, such as a service name inside a container network.
    Mitigation: The rule cannot see the network path, so confirm the link is private and trusted, then suppress the finding with a reason.
- Bad example: Code that triggers `security.plaintext-transport-literal` leaves plaintext http endpoint unaddressed.
- Good example: Code that satisfies `security.plaintext-transport-literal` makes plaintext http endpoint explicit or simpler.

### `security.shell-injection`

- Name: Shell injection
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.shell-injection` protects the security pillar by flagging shell injection before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported shell injection directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Behavior: Dynamic shell commands report in production. Prefer passing the executable and its arguments as a list.
- Bad example: Code that triggers `security.shell-injection` leaves shell injection unaddressed.
- Good example: Code that satisfies `security.shell-injection` makes shell injection explicit or simpler.

### `security.silent-except`

- Name: Silent except
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.silent-except` protects the security pillar by flagging silent except before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported silent except directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Behavior: A broad exception handler that only passes or continues a loop produces an advisory unless a comment explains why it swallows the exception.
- Bad example: Code that triggers `security.silent-except` leaves silent except unaddressed.
- Good example: Code that satisfies `security.silent-except` makes silent except explicit or simpler.

### `security.ssrf`

- Name: Server-side request forgery (SSRF)
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.ssrf` protects the security pillar by flagging server-side request forgery (ssrf) before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported server-side request forgery (ssrf) directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-918']`, `owasp` = `['A01:2025-Broken Access Control']`, `securitySeverity` = `'high'`
- Bad example: Code that triggers `security.ssrf` leaves server-side request forgery (ssrf) unaddressed.
- Good example: Code that satisfies `security.ssrf` makes server-side request forgery (ssrf) explicit or simpler.

### `security.timing-safe-comparison`

- Name: Digest compared without constant time
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `security.timing-safe-comparison` protects the security pillar by flagging digest compared without constant time before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported digest compared without constant time directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Behavior: A session value read under the literal key `text_hash` can be a plain text fingerprint. Other credential names in the comparison keep the warning visible.
- Common false-positive shapes:
  - A plain hash of public content can report beside a name containing a secret word. A literal `session.get()` key ending in `text_hash` counts as a content fingerprint when the key has no secret words.
    Mitigation: Use a name that identifies the public content being compared. Use `hmac.compare_digest()` for secret digests.
- Bad example: Code that triggers `security.timing-safe-comparison` leaves digest compared without constant time unaddressed.
- Good example: Code that satisfies `security.timing-safe-comparison` makes digest compared without constant time explicit or simpler.

### `security.unsafe-pickle`

- Name: Unsafe pickle deserialisation
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.unsafe-pickle` protects the security pillar by flagging unsafe pickle deserialisation before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported unsafe pickle deserialisation directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Behavior: Reports only when web request data reaches the loader in the same function, including the raw request body, cookies, uploaded files and base64 decoding of request text. Loads of caches, files on disk, sockets and library arguments stay quiet.
- Bad example: Code that triggers `security.unsafe-pickle` leaves unsafe pickle deserialisation unaddressed.
- Good example: Code that satisfies `security.unsafe-pickle` makes unsafe pickle deserialisation explicit or simpler.

### `security.unsafe-yaml-load`

- Name: Unsafe YAML load
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.unsafe-yaml-load` protects the security pillar by flagging unsafe yaml load before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported unsafe yaml load directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Behavior: A `yaml.load` call with no Loader always reports. `yaml.unsafe_load` and any other loader not proven safe report only when web request data, including the raw body or an uploaded file, reaches the stream in the same function. Explicit unsafe loads of repository files, caches and function arguments stay quiet. A fixed choice between SafeLoader and CSafeLoader stays quiet, including through a local optional importer that returns PyYAML on success and raises on failure.
- Security metadata: `cwe` = `['CWE-502']`, `owasp` = `['A08:2025-Software or Data Integrity Failures']`, `securitySeverity` = `'high'`
- Bad example: Code that triggers `security.unsafe-yaml-load` leaves unsafe yaml load unaddressed.
- Good example: Code that satisfies `security.unsafe-yaml-load` makes unsafe yaml load explicit or simpler.

### `security.weak-crypto`

- Name: Weak cryptographic hash
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: MD5 and SHA1 are broken for signatures, tokens, and password material, but they remain valid for cache keys and content digests. The rule reports them only where surrounding names or arguments imply security-sensitive material, so non-security digests stay quiet without configuration.
- Fix guidance: Use a KDF (argon2, bcrypt, scrypt, pbkdf2) for passwords and SHA-256 or better for signatures and tokens. When the digest is genuinely non-security, pass the standard-library keyword `usedforsecurity=False` rather than suppressing the rule.
- Confidence rationale: High confidence: the call target must resolve to a literal weak algorithm, and a security-context smell in the surrounding names or arguments is required before reporting.
- Behavior: MD5 and SHA-1 report in a security context, including passphrase arguments. MD5 or SHA-1 over fresh random bytes without password material, such as an HTTP Digest client nonce, stays quiet. A full MD5 digest can already satisfy a fixed local key length, so hashes inside the extension loop stay quiet when its first length check is false. The separate fast SHA-256 and SHA-512 password check looks for password-specific names.
- Security metadata: `cwe` = `['CWE-327', 'CWE-916']`, `owasp` = `['A04:2025-Cryptographic Failures']`, `securitySeverity` = `'medium'`
- Common false-positive shapes:
  - Reading `sha1().digest_size` to choose a random salt length queries a size rather than hashing security material.
    Mitigation: No setting is needed for a no-argument MD5 or SHA1 constructor used directly for `digest_size`. Empty constructors retained for incremental password hashing still report when enabled.
  - A cache key, ETag, or content digest whose surrounding names (token, signature, password) read as security material even though the value is not a secret.
    Mitigation: Pass `usedforsecurity=False`, which is the standard library's own non-security marker and suppresses the MD5/SHA1 finding without touching rule config.
  - A literal `usedforsecurity=False` on MD5 or SHA1 suppresses the finding even when the hashed value looks like a password. This is deliberate: the keyword is the caller's explicit non-security declaration, and only a literal False qualifies - True, 0, None, and dynamic flags all keep the finding.
    Mitigation: Fast password hashing is covered separately: SHA-256 and SHA-512 on password material still report regardless of the keyword, because no non-security reading of that call exists. Review `usedforsecurity=False` on MD5 in code review rather than expecting this rule to reject it.
- Bad example: `hashlib.md5(session_token.encode()).hexdigest()`
- Good example: `hashlib.md5(cache_key.encode(), usedforsecurity=False).hexdigest()` for a non-security digest, or a KDF for password material.

### `security.wide-exception-suppression`

- Name: Wide error suppression
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `security.wide-exception-suppression` protects the security pillar by flagging wide error suppression before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported wide error suppression directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - A best-effort cleanup or telemetry path can deliberately suppress every exception because failure must not replace the primary result.
    Mitigation: Catch the narrow expected exceptions, or suppress this rule at the reviewed boundary with the reason the fallback is intentionally fail-open.
- Bad example: Code that triggers `security.wide-exception-suppression` leaves wide error suppression unaddressed.
- Good example: Code that satisfies `security.wide-exception-suppression` makes wide error suppression explicit or simpler.

### `security.xxe`

- Name: XML external entity (XXE)
- Pillar: `security`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `security.xxe` protects the security pillar by flagging xml external entity (xxe) before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported xml external entity (xxe) directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Security metadata: `cwe` = `['CWE-611', 'CWE-776']`, `owasp` = `['A02:2025-Security Misconfiguration']`, `securitySeverity` = `'high'`
- Bad example: Code that triggers `security.xxe` leaves xml external entity (xxe) unaddressed.
- Good example: Code that satisfies `security.xxe` makes xml external entity (xxe) explicit or simpler.

### `sensitive-data.api-key-pattern`

- Name: API key pattern
- Pillar: `sensitive-data`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: no
- Rationale: Provider-prefixed API keys are high-signal credential leaks; keeping them under one rule avoids provider-specific config churn while the `vendor` metadata tells reviewers which console to rotate in.
- Fix guidance: Rotate the key with the provider, remove it from source, and load it from a secret manager or environment-specific runtime configuration.
- Confidence rationale: High confidence: each match requires a provider-specific prefix and minimum token length, with dummy/example placeholders skipped.
- Bad example: `GOOGLE_API_KEY = "AIza..."` or `SLACK_WEBHOOK = "https://hooks.slack.com/services/..."`
- Good example: `GOOGLE_API_KEY = os.environ["GOOGLE_API_KEY"]`

### `sensitive-data.aws-access-key`

- Name: AWS access key
- Pillar: `sensitive-data`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: `sensitive-data.aws-access-key` protects the sensitive-data pillar by flagging aws access key before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported aws access key directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Bad example: Code that triggers `sensitive-data.aws-access-key` leaves aws access key unaddressed.
- Good example: Code that satisfies `sensitive-data.aws-access-key` makes aws access key explicit or simpler.

### `sensitive-data.database-url-password`

- Name: Database URL with password
- Pillar: `sensitive-data`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: no
- Rationale: Credentialed database URLs in source usually expose direct data access.
- Fix guidance: Move real passwords to environment variables or a secret manager; use exact placeholders such as `password`, `change-me`, `dummy`, `fake`, or `redacted` only in examples.
- Confidence rationale: High confidence: exact URL userinfo pattern with exact placeholder escapes.
- Default-off reason: Opt-in: 0 of 7 judged findings were worth acting on across 8 evaluation findings, leaving too little evidence to establish the precision floor.
- Bad example: A database URL literal with a real password in the userinfo segment.
- Good example: `DATABASE_URL = "postgresql://user:change-me@host/db"`

### `sensitive-data.gcp-service-account-key`

- Name: GCP service-account key
- Pillar: `sensitive-data`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: Google service-account JSON files combine an account identity with private-key material; committed copies usually grant fleet access.
- Fix guidance: Remove the JSON key from source history, rotate it in Google Cloud IAM, and prefer Workload Identity or a runtime secret manager.
- Confidence rationale: High confidence: the rule requires the `service_account` type marker and private-key material in the same file, while short placeholders pass.
- Bad example: `{"type": "service_account", "private_key": "<redacted PEM key>"}`
- Good example: Load Google credentials from the runtime environment or Workload Identity.

### `sensitive-data.hardcoded-env-value`

- Name: Hardcoded env-file secret
- Pillar: `sensitive-data`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `sensitive-data.hardcoded-env-value` protects the sensitive-data pillar by flagging hardcoded env-file secret before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported hardcoded env-file secret directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - A non-secret value can use a key containing PASS, TOKEN, or SECRET while its length and entropy resemble a credential.
    Mitigation: Rename the non-secret key or move the value to runtime configuration so the env-file assignment no longer resembles committed secret material.
- Bad example: Code that triggers `sensitive-data.hardcoded-env-value` leaves hardcoded env-file secret unaddressed.
- Good example: Code that satisfies `sensitive-data.hardcoded-env-value` makes hardcoded env-file secret explicit or simpler.

### `sensitive-data.jwt-token`

- Name: JWT token
- Pillar: `sensitive-data`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: `sensitive-data.jwt-token` protects the sensitive-data pillar by flagging jwt token before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported jwt token directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Bad example: Code that triggers `sensitive-data.jwt-token` leaves jwt token unaddressed.
- Good example: Code that satisfies `sensitive-data.jwt-token` makes jwt token explicit or simpler.

### `sensitive-data.phi-pattern`

- Name: PHI pattern
- Pillar: `sensitive-data`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `sensitive-data.phi-pattern` protects the sensitive-data pillar by flagging phi pattern before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported phi pattern directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - A structurally valid synthetic SSN or labelled MRN outside the placeholder set can look like real health data.
    Mitigation: Use a recognized placeholder, or add a reasoned `sensitiveExclusions` entry for the exact reviewed rule and fixture path.
- Bad example: Code that triggers `sensitive-data.phi-pattern` leaves phi pattern unaddressed.
- Good example: Code that satisfies `sensitive-data.phi-pattern` makes phi pattern explicit or simpler.

### `sensitive-data.private-key`

- Name: Private key
- Pillar: `sensitive-data`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: Private-key headers can identify committed credentials, including incomplete or escaped key material. Two adjacent uppercase parser constants containing only matching BEGIN/END marker literals carry no key body.
- Fix guidance: Move the private key out of the repository. Rotate the key, store the new one in a secret manager, and reference it at runtime.
- Confidence rationale: High confidence in the presence of a private-key header. Complete placeholder blocks and exact marker-only assignment pairs are excluded; bare headers and short opaque bodies still require review.
- Common false-positive shapes:
  - Two consecutive uppercase constant assignments containing only matching private-key BEGIN/END markers.
    Mitigation: The marker-only pair is excluded; opaque content between the assignments and unmatched markers still report.
- Bad example: A private-key header accompanied by opaque key material in repository source.
- Good example: Load the private key from a secret manager at runtime.

### `sensitive-data.url-credentials`

- Name: URL embedded credentials
- Pillar: `sensitive-data`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: no
- Rationale: Inline HTTP(S) userinfo credentials are easy to miss in review and often end up copied into logs, package config, or deployment scripts.
- Fix guidance: Remove `user:password@` from the URL and pass authentication via headers, environment variables, or a secret store.
- Confidence rationale: High confidence: the rule scopes to explicit `http(s)://user:password@` userinfo and skips common placeholder passwords and template segments such as `{}`, `%s`, or a password holding `/` or `:`.
- Bad example: `REMOTE = "https://deploy:<password>@api.example.test"`
- Good example: `REMOTE = "https://api.example.test"` plus a runtime Authorization header.

### `size.attribute-count`

- Name: Attribute count
- Pillar: `size`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `size.attribute-count` protects the size pillar by flagging attribute count before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported attribute count directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Config threshold: `threshold` = `15`, `severity` = `error`
- Threshold metadata: `measuredValue`, `threshold`, `thresholdDirection`, `thresholdType`
- Threshold direction: `above`
- Bad example: Code that triggers `size.attribute-count` leaves attribute count unaddressed.
- Good example: Code that satisfies `size.attribute-count` makes attribute count explicit or simpler.

### `size.average-function-length`

- Name: Average function length per class
- Pillar: `size`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `size.average-function-length` protects the size pillar by flagging average function length per class before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported average function length per class directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Config threshold: `threshold` = `100`, `severity` = `error`
- Threshold metadata: `measuredValue`, `threshold`, `thresholdDirection`, `thresholdType`
- Threshold direction: `above`
- Bad example: Code that triggers `size.average-function-length` leaves average function length per class unaddressed.
- Good example: Code that satisfies `size.average-function-length` makes average function length per class explicit or simpler.

### `size.class-length`

- Name: Class length
- Pillar: `size`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `size.class-length` protects the size pillar by flagging class length before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported class length directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Config threshold: `threshold` = `1000`, `severity` = `error`
- Threshold metadata: `measuredValue`, `threshold`, `thresholdDirection`, `thresholdType`
- Threshold direction: `above`
- Bad example: Code that triggers `size.class-length` leaves class length unaddressed.
- Good example: Code that satisfies `size.class-length` makes class length explicit or simpler.

### `size.file-length`

- Name: File length
- Pillar: `size`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `size.file-length` protects the size pillar by flagging file length before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported file length directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Config threshold: `threshold` = `1000`, `severity` = `error`
- Threshold metadata: `measuredValue`, `threshold`, `thresholdDirection`, `thresholdType`
- Threshold direction: `above`
- Bad example: Code that triggers `size.file-length` leaves file length unaddressed.
- Good example: Code that satisfies `size.file-length` makes file length explicit or simpler.

### `size.function-length`

- Name: Function length
- Pillar: `size`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `size.function-length` protects the size pillar by flagging function length before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported function length directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Config threshold: `threshold` = `100`, `severity` = `error`
- Threshold metadata: `measuredValue`, `threshold`, `thresholdDirection`, `thresholdType`
- Threshold direction: `above`
- Bad example: Code that triggers `size.function-length` leaves function length unaddressed.
- Good example: Code that satisfies `size.function-length` makes function length explicit or simpler.

### `size.parameter-count`

- Name: Parameter count
- Pillar: `size`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `size.parameter-count` protects the size pillar by flagging parameter count before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported parameter count directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Config threshold: `threshold` = `10`, `severity` = `error`
- Threshold metadata: `measuredValue`, `threshold`, `thresholdDirection`, `thresholdType`
- Threshold direction: `above`
- Bad example: Code that triggers `size.parameter-count` leaves parameter count unaddressed.
- Good example: Code that satisfies `size.parameter-count` makes parameter count explicit or simpler.

### `size.public-method-count`

- Name: Public method count
- Pillar: `size`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: yes
- Rationale: `size.public-method-count` protects the size pillar by flagging public method count before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported public method count directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Config threshold: `threshold` = `10`, `severity` = `error`
- Threshold metadata: `measuredValue`, `threshold`, `thresholdDirection`, `thresholdType`
- Threshold direction: `above`
- Bad example: Code that triggers `size.public-method-count` leaves public method count unaddressed.
- Good example: Code that satisfies `size.public-method-count` makes public method count explicit or simpler.

### `test-quality.discarded-check`

- Name: Discarded test comparison
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: no
- Rationale: A bare comparison can evaluate to False while the test still passes.
- Fix guidance: Assert the comparison or use its result in a branch that fails the test.
- Confidence rationale: High confidence: the comparison stands alone. The rule skips try blocks and context managers except recognized unittest.mock.patch and patch.object calls.
- Bad example: await response.read() == b""
- Good example: assert await response.read() == b""

### `test-quality.empty-parametrize`

- Name: Empty parametrize
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: `test-quality.empty-parametrize` protects the test-quality pillar by flagging empty parametrize before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported empty parametrize directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Bad example: Code that triggers `test-quality.empty-parametrize` leaves empty parametrize unaddressed.
- Good example: Code that satisfies `test-quality.empty-parametrize` makes empty parametrize explicit or simpler.

### `test-quality.excessive-mocking`

- Name: Excessive mocking
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `test-quality.excessive-mocking` protects the test-quality pillar by flagging excessive mocking before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported excessive mocking directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Named thresholds: `maxMocks` = `4`
- Common false-positive shapes:
  - A coordinator test can legitimately isolate several collaborators because orchestration is the production responsibility under test.
    Mitigation: Use a higher-level test or tune `thresholds.maxMocks` for suites whose reviewed subject is an orchestrator.
- Bad example: Code that triggers `test-quality.excessive-mocking` leaves excessive mocking unaddressed.
- Good example: Code that satisfies `test-quality.excessive-mocking` makes excessive mocking explicit or simpler.

### `test-quality.global-state-mutation`

- Name: Global state mutation in test
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `test-quality.global-state-mutation` protects the test-quality pillar by flagging global state mutation in test before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported global state mutation in test directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - A test can restore a `global` binding in a fixture or `finally` block, but this rule reports the declaration without evaluating cleanup.
    Mitigation: Use `monkeypatch` or a fixture-owned state boundary, or suppress the reviewed test with the cleanup guarantee.
- Bad example: Code that triggers `test-quality.global-state-mutation` leaves global state mutation in test unaddressed.
- Good example: Code that satisfies `test-quality.global-state-mutation` makes global state mutation in test explicit or simpler.

### `test-quality.loop-assertion-without-message`

- Name: Loop assertion without message
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: no
- Rationale: `test-quality.loop-assertion-without-message` protects the test-quality pillar by flagging loop assertion without message before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported loop assertion without message directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - The compared item can already have a stable, descriptive repr that identifies the failing iteration without a custom assertion message.
    Mitigation: Add an iteration-specific message or parametrize the cases; otherwise suppress the reviewed loop when failure output is already unambiguous.
- Bad example: Code that triggers `test-quality.loop-assertion-without-message` leaves loop assertion without message unaddressed.
- Good example: Code that satisfies `test-quality.loop-assertion-without-message` makes loop assertion without message explicit or simpler.

### `test-quality.mock-only-test`

- Name: Mock-only test
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `test-quality.mock-only-test` protects the test-quality pillar by flagging mock-only test before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported mock-only test directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - An interaction can be the complete contract, such as proving an event was dispatched or a boundary received a mapped payload.
    Mitigation: Keep an explicit mock expectation and suppress the reviewed test, or add an assertion on an observable result when the contract is not purely interaction-based.
- Bad example: Code that triggers `test-quality.mock-only-test` leaves mock-only test unaddressed.
- Good example: Code that satisfies `test-quality.mock-only-test` makes mock-only test explicit or simpler.

### `test-quality.mocking-domain-object`

- Name: Mocking domain object
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `test-quality.mocking-domain-object` protects the test-quality pillar by flagging mocking domain object before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported mocking domain object directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Options: `domain_namespaces` = `[]`
- Common false-positive shapes:
  - A configured domain namespace can also contain ports or interfaces that are appropriate mock boundaries.
    Mitigation: Narrow `options.domain_namespaces` to concrete domain-object packages or use a small fake for the reviewed port.
- Bad example: Code that triggers `test-quality.mocking-domain-object` leaves mocking domain object unaddressed.
- Good example: Code that satisfies `test-quality.mocking-domain-object` makes mocking domain object explicit or simpler.

### `test-quality.naming-consistency`

- Name: Test-naming consistency
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `test-quality.naming-consistency` protects the test-quality pillar by flagging test-naming consistency before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported test-naming consistency directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - A test suite in migration can intentionally mix class names such as `TestOrder` and `InvoiceTest`.
    Mitigation: Complete the rename when compatibility permits, or suppress the file-level advisory with the migration reason.
- Bad example: Code that triggers `test-quality.naming-consistency` leaves test-naming consistency unaddressed.
- Good example: Code that satisfies `test-quality.naming-consistency` makes test-naming consistency explicit or simpler.

### `test-quality.no-assertions`

- Name: Test without assertions
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: no
- Rationale: Collected tests without assertions are easy to mistake for coverage.
- Fix guidance: Assert behaviour directly, use framework assertions, or call a clear `assert_*` helper; keep pytest fixtures and conftest support code as support.
- Confidence rationale: High confidence: collected-test scope with assertion statements, framework assertions, raises/warns contexts, and `assert_*` helpers.
- Default-off reason: Opt-in: 7 of 36 judged findings were worth acting on, below the 0.70 test-quality precision floor.
- Common false-positive shapes:
  - A test can assert through a matcher that raises on a mismatch without an `assert` name, such as pytest's `result.stderr.fnmatch_lines([...])` in `testing/test_junitxml.py`.
    Mitigation: Call the matcher through an `assert_*` helper, or suppress the reviewed test with `# gruff: disable=test-quality.no-assertions` and the matcher that asserts.
  - A smoke test can pass by not raising, such as requests' `test_can_access_urllib3_attribute`, whose whole body is one attribute access.
    Mitigation: Assert on the value the call or access returns, or suppress the reviewed test with its does-not-raise contract.
- Bad example: `def test_saves_user(): service.save(user)`
- Good example: `def test_saves_user(): service.save(user); assert_user_saved(user)`

### `test-quality.pytest-coverage-source-missing`

- Name: Coverage source missing
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `test-quality.pytest-coverage-source-missing` protects the test-quality pillar by flagging coverage source missing before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported coverage source missing directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - Coverage source can be supplied by CI arguments, `.coveragerc`, or environment settings that the pyproject-only check does not read.
    Mitigation: Declare `[tool.coverage.run]` source, or suppress the project finding after checking the external coverage command.
- Bad example: Code that triggers `test-quality.pytest-coverage-source-missing` leaves coverage source missing unaddressed.
- Good example: Code that satisfies `test-quality.pytest-coverage-source-missing` makes coverage source missing explicit or simpler.

### `test-quality.pytest-deprecations-not-fatal`

- Name: Pytest deprecations not fatal
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `test-quality.pytest-deprecations-not-fatal` protects the test-quality pillar by flagging pytest deprecations not fatal before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported pytest deprecations not fatal directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - CI can turn deprecations into errors through command-line warning flags or environment settings that the pyproject-only check does not read.
    Mitigation: Declare the error filter in `[tool.pytest.ini_options].filterwarnings`, or suppress the project finding after verifying the external gate.
- Bad example: Code that triggers `test-quality.pytest-deprecations-not-fatal` leaves pytest deprecations not fatal unaddressed.
- Good example: Code that satisfies `test-quality.pytest-deprecations-not-fatal` makes pytest deprecations not fatal explicit or simpler.

### `test-quality.pytest-strict-config-missing`

- Name: Pytest strict-config missing
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `test-quality.pytest-strict-config-missing` protects the test-quality pillar by flagging pytest strict-config missing before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported pytest strict-config missing directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - CI can pass pytest strict flags on the command line while pyproject omits them, or a plugin compatibility shim can require permissive markers.
    Mitigation: Add both flags to `[tool.pytest.ini_options].addopts`, or suppress the finding with the verified external gate or compatibility reason.
- Bad example: Code that triggers `test-quality.pytest-strict-config-missing` leaves pytest strict-config missing unaddressed.
- Good example: Code that satisfies `test-quality.pytest-strict-config-missing` makes pytest strict-config missing explicit or simpler.

### `test-quality.repeated-structure-missing-parametrize`

- Name: Repeated structure without parametrize
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: yes
- Rationale: With `groupFindings`, three or more matching tests produce one consolidation candidate. Declarations anywhere in a body retain their literal values, documentation and decorators; ordinary values still normalize by kind. Group mode is enabled by default; set groupFindings to false for legacy per-test findings.
- Fix guidance: Address the reported repeated structure without parametrize directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Named thresholds: `minGroupSize` = `3`
- Options: `groupFindings` = `True`
- Common false-positive shapes:
  - Three named scenarios can share one AST shape while their separate names and failures are the contract, especially when only literal values differ.
    Mitigation: Parametrize the cases or tune `thresholds.minGroupSize`; suppress the group when separate scenario identities are intentionally retained.
- Bad example: Code that triggers `test-quality.repeated-structure-missing-parametrize` leaves repeated structure without parametrize unaddressed.
- Good example: Code that satisfies `test-quality.repeated-structure-missing-parametrize` makes repeated structure without parametrize explicit or simpler.

### `test-quality.setup-bloat`

- Name: Setup bloat
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: no
- Rationale: `test-quality.setup-bloat` protects the test-quality pillar by flagging setup bloat before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported setup bloat directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Default-off reason: Opt-in: 7 of 16 judged findings were worth acting on, below the 0.70 test-quality precision floor. Explicit enablement keeps the production-hook exemption; default scans omit this rule's findings.
- Named thresholds: `maxSetupLines` = `30`
- Common false-positive shapes:
  - A costly domain fixture can be longer than its deliberately small focused tests without representing accidental shared state.
    Mitigation: Extract factories or tune `thresholds.maxSetupLines` after confirming the shared setup is the reviewed suite boundary.
- Bad example: Code that triggers `test-quality.setup-bloat` leaves setup bloat unaddressed.
- Good example: Code that satisfies `test-quality.setup-bloat` makes setup bloat explicit or simpler.

### `test-quality.static-analysis-redundant-test`

- Name: Static-analysis-redundant test candidate
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `high`
- Default enabled: yes
- Rationale: A test that asserts a class or member is declared restates a fact the parser already proves; the assertion adds no behavioural coverage beyond what static analysis gives for free.
- Fix guidance: Remove only the redundant assertion, or replace it with behavioural evidence - call the member and assert on the result.
- Confidence rationale: High confidence: the rule fires only on literal references to a class declared in the same parsed file and skips every dynamic, imported, instance-bound, or private shape.
- Common false-positive shapes:
  - Public API or compatibility contract where runtime existence is the behaviour under test.
    Mitigation: Keep the test when the runtime contract is intentional; gruff reports this as a candidate, not a deletion command.
- Bad example: `def test_has_render(): assert hasattr(ShapeService, 'render')`
- Good example: `def test_render(): assert ShapeService().render() == 'shape'`

### `test-quality.sut-not-called`

- Name: System under test never called
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: no
- Rationale: `test-quality.sut-not-called` protects the test-quality pillar by flagging system under test never called before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported system under test never called directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Default-off reason: Opt-in: 9 of 28 judged findings were worth acting on, below the 0.70 test-quality precision floor.
- Common false-positive shapes:
  - A contract test can validate module constants or metadata using only builtins and test helpers, with no callable system under test.
    Mitigation: Assert through the public contract where possible, or suppress the reviewed test with the declarative surface it verifies.
- Bad example: Code that triggers `test-quality.sut-not-called` leaves system under test never called unaddressed.
- Good example: Code that satisfies `test-quality.sut-not-called` makes system under test never called explicit or simpler.

### `test-quality.test-function-too-long`

- Name: Test function too long
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `error`
- Confidence: `high`
- Default enabled: no
- Rationale: `test-quality.test-function-too-long` protects the test-quality pillar by flagging test function too long before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported test function too long directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Default-off reason: Opt-in: 9 of 25 judged findings were worth acting on, below the 0.70 test-quality precision floor. Explicit enablement keeps the literal response-snapshot exemption; default scans omit this rule's findings.
- Config threshold: `threshold` = `100`, `severity` = `error`
- Threshold metadata: `measuredValue`, `threshold`, `thresholdDirection`, `thresholdType`
- Threshold direction: `above`
- Bad example: Code that triggers `test-quality.test-function-too-long` leaves test function too long unaddressed.
- Good example: Code that satisfies `test-quality.test-function-too-long` makes test function too long explicit or simpler.

### `test-quality.test-longer-than-sut`

- Name: Test longer than SUT
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `advisory`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `test-quality.test-longer-than-sut` protects the test-quality pillar by flagging test longer than sut before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported test longer than sut directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Options: `ratio` = `2.0`
- Common false-positive shapes:
  - A table-driven contract test can need many scenarios around one short same-file function, so line ratio overstates duplication.
    Mitigation: Split or extract setup, or tune `options.ratio` after reviewing the scenario coverage.
- Bad example: Code that triggers `test-quality.test-longer-than-sut` leaves test longer than sut unaddressed.
- Good example: Code that satisfies `test-quality.test-longer-than-sut` makes test longer than sut explicit or simpler.

### `test-quality.trivial-assertion`

- Name: Trivial assertion
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: `test-quality.trivial-assertion` protects the test-quality pillar by flagging trivial assertion before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported trivial assertion directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Bad example: Code that triggers `test-quality.trivial-assertion` leaves trivial assertion unaddressed.
- Good example: Code that satisfies `test-quality.trivial-assertion` makes trivial assertion explicit or simpler.

### `test-quality.unused-mock`

- Name: Unused mock
- Pillar: `test-quality`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: `test-quality.unused-mock` protects the test-quality pillar by flagging unused mock before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported unused mock directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Bad example: Code that triggers `test-quality.unused-mock` leaves unused mock unaddressed.
- Good example: Code that satisfies `test-quality.unused-mock` makes unused mock explicit or simpler.

### `waste.empty-function`

- Name: Empty function
- Pillar: `dead-code`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `medium`
- Default enabled: yes
- Rationale: `waste.empty-function` protects the dead-code pillar by flagging empty function before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported empty function directly.
- Confidence rationale: Medium confidence: the rule uses bounded heuristics with known safe escapes.
- Common false-positive shapes:
  - A docstring counts as a reason only when it opens by saying that the function does nothing, or when it offers the method to subclasses. Other docstrings do not explain the empty body to the rule.
    Mitigation: Say in a comment inside the body why it is empty. The rule accepts that as the reason.
  - A typed signature stub with an `...` body reports as empty when its declaration falls outside the rule's stub exemptions.
    Mitigation: Keep the typed signature and `...` together so the declaration reads as a signature stub.
- Bad example: Code that triggers `waste.empty-function` leaves empty function unaddressed.
- Good example: Code that satisfies `waste.empty-function` makes empty function explicit or simpler.

### `waste.unreachable-code`

- Name: Unreachable code
- Pillar: `dead-code`
- Tier: `v0.1`
- Default severity: `warning`
- Confidence: `high`
- Default enabled: yes
- Rationale: `waste.unreachable-code` protects the dead-code pillar by flagging unreachable code before it becomes costly to review, maintain, or trust.
- Fix guidance: Address the reported unreachable code directly.
- Confidence rationale: High confidence: the rule matches precise AST or source patterns.
- Bad example: Code that triggers `waste.unreachable-code` leaves unreachable code unaddressed.
- Good example: Code that satisfies `waste.unreachable-code` makes unreachable code explicit or simpler.

## Confidence evidence

A rule's confidence follows its measured precision: high at an error-adjusted score of 0.85 or more, medium from 0.70, low below, and a raise needs the lower bound of its 95% interval to clear the new band. These default-on rules have no measurement that sets their confidence, so the value below is inherited, not measured:

| Rule | Confidence | Measurement |
|---|---|---|
| `complexity.nesting-depth` | high | too-few |
| `correctness.substring-vocabulary-match` | medium | unmeasured |
| `correctness.unsafe-numeric-coercion` | high | unmeasured |
| `dead-code.unused-private-attribute` | medium | insufficient |
| `design.runtime-sys-path-mutation` | high | unmeasured |
| `design.single-implementor-protocol` | medium | unmeasured |
| `docs.missing-readme` | medium | unmeasured |
| `docs.stale-param-doc` | medium | insufficient |
| `docs.todo-density` | medium | insufficient |
| `naming.test-naming-consistency` | medium | unmeasured |
| `security.cors-wildcard-with-credentials` | high | unmeasured |
| `security.dependency-git-reference` | high | too-few |
| `security.dependency-local-path` | high | unmeasured |
| `security.dependency-url-reference` | high | unmeasured |
| `security.disabled-ssl-verification` | high | too-few |
| `security.extract-compact-user-input` | medium | unmeasured |
| `security.flask-debug-enabled` | high | too-few |
| `security.github-actions-broad-permissions` | high | unmeasured |
| `security.github-actions-pull-request-target` | high | unmeasured |
| `security.github-actions-remote-shell` | high | unmeasured |
| `security.hardcoded-bind-all-interfaces` | medium | too-few |
| `security.insecure-random` | medium | too-few |
| `security.insecure-tls-protocol` | high | too-few |
| `security.jinja2-autoescape-off` | high | too-few |
| `security.paramiko-no-host-key-check` | high | too-few |
| `security.path-traversal` | high | unmeasured |
| `security.ssrf` | high | too-few |
| `security.wide-exception-suppression` | medium | too-few |
| `sensitive-data.aws-access-key` | high | too-few |
| `sensitive-data.gcp-service-account-key` | high | too-few |
| `sensitive-data.hardcoded-env-value` | medium | unmeasured |
| `sensitive-data.jwt-token` | high | unmeasured |
| `sensitive-data.phi-pattern` | medium | unmeasured |
| `size.average-function-length` | high | unmeasured |
| `test-quality.discarded-check` | high | unmeasured |
| `test-quality.empty-parametrize` | high | unmeasured |
| `test-quality.excessive-mocking` | medium | unmeasured |
| `test-quality.global-state-mutation` | medium | unmeasured |
| `test-quality.mock-only-test` | medium | unmeasured |
| `test-quality.mocking-domain-object` | medium | unmeasured |
| `test-quality.naming-consistency` | medium | insufficient |
| `test-quality.pytest-coverage-source-missing` | medium | unmeasured |
| `test-quality.pytest-deprecations-not-fatal` | medium | unmeasured |
| `test-quality.pytest-strict-config-missing` | medium | unmeasured |
| `test-quality.static-analysis-redundant-test` | high | unmeasured |
| `test-quality.test-longer-than-sut` | medium | unmeasured |
| `test-quality.unused-mock` | high | unmeasured |
| `waste.unreachable-code` | high | unmeasured |

## Suppressing Findings

Use explicit gruff rule ids when a finding is a known false positive.
Suppressions are applied after rule execution and before scoring/reporting.

Suppress one rule on the same line:

```python
app.run(host="0.0.0.0")  # gruff: disable=security.hardcoded-bind-all-interfaces
```

Suppress one or more rules on the next physical line:

```python
# gruff: disable-next=security.weak-crypto,security.timing-safe-comparison
return hashlib.md5(token).hexdigest() == expected_signature
```

Suppress one or more rules for the current file:

```python
# gruff: disable-file=size.file-length
```

`# noqa` remains rule-local compatibility behavior and is not a global gruff suppression.

## Choosing Rules

Run all defaults:

```bash
gruff-py analyse src/
```

Disable a rule:

```yaml
rules:
  docs.missing-function-docstring:
    enabled: false
```

Set one threshold for a metric rule:

```yaml
rules:
  size.file-length:
    threshold: 900
    severity: error
```

Adjust a named threshold knob:

```yaml
rules:
  test-quality.excessive-mocking:
    thresholds:
      maxMocks: 4
```
