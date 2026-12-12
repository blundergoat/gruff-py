---
category: verification
last_reviewed: 2026-11-22
---

## Lesson: An Edit's new_string must re-include any trailing boundary its old_string captured as context

**Created:** 2026-06-13
**Incident:** While inserting the `## v0.4.1 - Unreleased` CHANGELOG section, the
first Edit used `old_string` ending in the existing `## v0.4.0 - 2026-06-11`
header (captured purely as an anchor) but the `new_string` ended at the new
v0.4.1 bullet and never re-included the `## v0.4.0` line. The header was
silently deleted, merging all of v0.4.0's bullets into the v0.4.1 section.
Five later CHANGELOG edits all anchored on v0.4.1 bullets, so none of them
re-touched the boundary and the corruption survived undetected until a
`grep -n "^## v0.4"` during the close-out status check returned only one match
instead of two.

**Fix / guard:** When an Edit's `old_string` reaches past the intended change
to grab a trailing structural marker (a section header, a closing brace/bracket,
a sentinel comment) only as insertion context, the `new_string` MUST reproduce
that marker verbatim at its end. After any prepend-or-insert edit to a
section-structured file (CHANGELOG, docs with `##` headers, ordered config
blocks), verify the structural invariant before moving on — e.g.
`grep -n '^## ' CHANGELOG.md` and confirm the expected number of section
headers, or count bullets per section. This is the editing analogue of the
existing footgun about confabulated tool output: do not assume an insert left
neighbouring structure intact — check it. See `.goat-flow/learning-loop/footguns/`
for the related "re-establish ground truth before editing" guidance.

## Lesson: Verify changed-region hunk tests against real finding spans

**Created:** 2026-06-02
**Incident:** During M04 hook-native changed-code gate testing, the agent first
expected `--changed-scope hunk` to exclude a missing-function-docstring finding
when only the function body changed. The focused test failed because
`src/gruffpy/rule/docs/missing_function_docstring_rule.py`
(search: `end_line=node.end_lineno`) reports the finding across the whole
function span, and `src/gruffpy/analysis/changed_region.py`
(search: `def is_finding_location_changed`) correctly treats any overlap
between `line`-`end_line` and the changed hunk as in-scope. The fix was to use
a single-line security call finding outside the edited hunk but inside the
changed function for the symbol-vs-hunk regression.

When testing changed-region hunk behaviour, read the rule's `Finding` location
shape first. Do not assume hunk filtering uses only the primary line; it uses
the full reported location span when `end_line` is present.

## Lesson: Anchor-only aggregate filtering must include decorated headers

**Created:** 2026-06-08
**Incident:** While aligning symbol-scope changed-region filtering for
file/class aggregate findings, the first anchor-only implementation tested only
`finding.line`. Reading `src/gruffpy/rule/size/class_length_rule.py` (search:
`line=_start_line(node)`) and `src/gruffpy/rule/size/_lines.py` (search:
`decorators`) showed `size.class-length` anchors decorated classes at the first
decorator line, while `src/gruffpy/analysis/changed_region.py` declaration
ranges start at the `class` line. That meant an edit to the class header line
would suppress the class-length finding even though the edit touched the
aggregate anchor surface. The correction was to include the matching declaration
header line when anchoring symbol-scoped aggregate findings.

When changing anchor-only symbol filtering, test decorated declarations as well
as undecorated ones. The relevant anchor may be a small header range, not only a
single reported line.

## Lesson: New root commands must update the static root menu

**Created:** 2026-06-08
**Incident:** While adding the `hook` command for the agent-hook contract,
`tests/integration/test_hook_contract.py` proved direct invocation worked, but
the full CLI smoke suite failed because `gruff-py --help` did not list `hook`.
Reading `src/gruffpy/cli_menu.py` showed the root help screen is rendered from
a static `_root_menu_commands` list, separate from Click's command registry in
`src/gruffpy/cli.py`.

When adding or renaming a root command, update both the Click registration and
`src/gruffpy/cli_menu.py`, then run the full
`uv run pytest tests/integration/test_cli_smoke.py` rather than only invoking
the new command directly.

## Lesson: Read the rule body before calling a rule dead or leftover

**Created:** 2026-05-22
**Incident:** While scoping security-scan improvements, the agent claimed
`src/gruffpy/rule/security/extract_compact_user_input_rule.py` and the
`security.variable-import` rule file "look like PHP-port
leftovers" based solely on the PHP-flavoured rule IDs
(`security.extract-compact-user-input`, `security.variable-import`). Reading
the files showed both target real Python risks - `f(**request.json)` kwargs
splat across Flask/Django/FastAPI, and `importlib.import_module(non_literal)`
/ `__import__(non_literal)`. Tests pass (`8 passed`) and both rules pull
weight. The agent had to retract the hypothesis to the user. 0.7.0 later
deleted `security.variable-import` on measured precision, not lineage: `.goat-flow/learning-loop/decisions/ADR-029-rules-wrong-more-often-than-right-are-retired.md` (search: `## Security rules deleted in 0.7.0`).

When a rule ID's lineage suggests it might not apply to this language, the
ID is not evidence - read the `analyse` method and tests before stating
"looks like a leftover" or "probably dead". This is a CLAUDE.md
hallucination red-flag #4 ("looks like", "probably") applied to dead-code
hypotheses, not just verification claims.

## Lesson: Run targeted formatting before broad verification on dirty surfaces

**Created:** 2026-05-18
**Updated:** 2026-10-17
**Incident:** During M25, `uv run ruff format --check src tests` mixed a new
touched-file formatting issue with pre-existing unrelated formatting drift
outside the patch. The correction was to run `uv run ruff format` only on the
M25-touched files, then keep the repo-wide format check marked as blocked by
unrelated drift.

The same sequencing mistake recurred twice during the 0.5.0 config work: M08's
broad gate found three owned files, then M10's broad gate found the three new
test files and a later assertion split left one of them unformatted again. In
each case, focused behavior was already green and the broad failure added only
a formatter round trip.

The recurrence appeared again across naming-rule calibration: one edited rule
and a later identifier-quality test each needed a formatter round trip after
focused behavior was green. Touched-file checks caught both before the final
broad ladder, and replaying focused/static gates cleared the failures without
touching unrelated source.

The cross-module private-function liveness batch repeated the same trap: three
approved source and test files needed formatting after the focused behavior
passed. Formatting only those paths, then replaying the focused and
repository-wide checks, kept unrelated reporting worktree files untouched.

After any test/source edit batch, run a touched-file formatter check or pass
before the repo-wide non-mutating gate, even when the repository was clean at
the start. Then rerun the touched focused tests. This separates agent-owned
formatting from unrelated drift and prevents a later assertion split from
invalidating an otherwise final gate ladder.

**Recurrence 2026-10-17:** The return-documentation repair's formatter left a 151-character remediation string, and Ruff lint rejected it with E501. Split adjacent string literals without changing the emitted text, then rerun both lint and formatter checks on the written paths. Evidence: `src/gruffpy/rule/docs/missing_return_doc_rule.py` (search: `_missing_return_doc_finding`); the corrected focused run passed 25 tests.

## Lesson: Re-run raw-source analyzers after formatting fixture strings

**Created:** 2026-05-18
**Incident count:** 5
**Latest occurrence:** 2026-10-17
**Incident:** While removing `docs.todo-density` findings from
`src/gruffpy/rule/sensitive_data/hardcoded_env_value_rule.py`,
`tests/unit/rule/docs/test_todo_density_rule.py`,
`tests/unit/rule/docs/test_docs_pillar_integration.py`, and
`tests/unit/rule/waste/test_commented_out_code_rule.py`, adjacent string
literal splits were formatted back into raw marker tokens. The focused tests
still passed, but `uv run gruff-py analyse src/ --format json --fail-on none`
and `uv run gruff-py analyse . --format json --fail-on none` still reported
`docs.todo-density`.

**Updated:** 2026-06-02. During the sensitive-data rule expansion, focused rule
and reporter tests passed, but `uv run gruff-py analyse src tests --format json
--fail-on none --no-baseline` reported new sensitive-data findings from raw
Google API-key suffixes, service-account examples, URL credentials, and email-
shaped placeholders embedded in test/doc fixtures. The correction was to split
synthetic fixture strings at source level and tighten the GCP detector so its
own docstring did not satisfy the marker co-occurrence rule.

**Updated:** 2026-06-02. Dogfood later flagged the scp-style Git fixture string
`git@github.com:org/repo.git` as `sensitive-data.pii-test-fixture` because the
user/host segment is email-shaped. The correct fix was not to suppress the
finding or weaken real-email detection; it was to teach the PII rule that
`git@host:path` is a VCS reference while keeping realistic emails with ordinary
punctuation reportable.

When a rule scans raw source text and tests need runtime strings containing
trigger tokens, use a construction that the formatter will not fold back into
the raw token, such as `"".join(("TO", "DO"))`, and re-run the analyzer after
formatting rather than trusting the unit test alone.

**Recurrence 2026-10-03:** CI's Gruff self-check failed partly on an existing
split, `_GROUPED_DECIMAL` in the `sensitive-data.pii-test-fixture` tests (deleted in `7f146cc`):
`"1,234," + "567.1234567"` still matched `_PHONE_RE` because its second half
alone is a 3-3-4 digit run. A split must leave no single literal that matches
the trigger; `"567." + "1234567"` cleared it with the same runtime value.

**Recurrence 2026-10-17:** The silent-except repair and its unfinished-handling test exposed raw marker literals to the density rule. Preserve their runtime words with formatter-stable joins, then format and rerun the selected analyzer. No suppression or density threshold changed. Evidence: `src/gruffpy/rule/security/silent_except_rule.py` (search: `_UNFINISHED_MARKERS`) and `tests/unit/rule/security/test_silent_except_rule.py` (search: `unfinished-handling`).

## Lesson: Test directive parsers against reason delimiters before dogfood

**Created:** 2026-05-20
**Incident:** During M24, the first `docs.ignore-directive-reason` tests showed
that `src/gruffpy/rule/docs/ignore_directive_reason_rule.py` initially let the
`noqa` directive regex consume `- re-exported public API` as part of the
directive, while `type: ignore[attr-defined]` stopped before the bracketed
code. Focused tests caught the bug before the rule was registered for dogfood.

When implementing source-comment directive parsers, test each supported
directive with no reason, `-` / `--` reasons, second-`#` reasons, and bracketed
payloads before broad dogfood. The regex should stop at the reason delimiter,
not include the rationale in the directive payload.

## Lesson: Parser-confirmed comment heuristics need compound-header fixtures

**Created:** 2026-06-10
**Incident:** While making `waste.commented-out-code` tokenize only real COMMENT
tokens, the first implementation preserved parser confirmation but treated a
commented compound header such as `# if enabled:` as invalid Python. The focused
test failed (`test_commented_if_fires` expected one finding, got zero) because a
real commented-out block often appears as only the header line. The correction
was to probe colon-ended headers with an inserted `pass` body before rejecting
the comment as non-code.

When a source-text rule uses parser confirmation on snippets, include
single-line compound headers (`if`, `for`, `while`, `try`, `with`, `def`,
`class`) in counter-fixtures. A raw snippet can be incomplete yet still be a
high-signal commented-out-code shape.

## Lesson: Scan scratch repos from their own project roots

**Created:** 2026-06-10
**Incident:** While re-testing the scan-test repos in the scratchpad, the
first scan from the gruff-py repo root returned zero files because the dogfood
config ignores `.goat-flow/`. Adding `--include-ignored` fixed discovery but
changed semantics: `docs.missing-readme` evaluated the common
`scan-test-repos/` parent instead of each child repo. The correct reproduction
was to run `uv --project /path/to/gruff-py run gruff-py ... .` from inside each
target repo, preserving per-repo project-root rules and matching old file
counts.

When comparing scan-test repos under a scratch directory, validate
`filesParsed` and project-root findings before trusting timing or counts. A
fast zero-file scan and a parent-root README finding are setup bugs, not product
results.

## Lesson: Rule removals must update dogfood config before full pytest

**Created:** 2026-05-20
**Incident:** Removing `docs.todo-actionability` from
`src/gruffpy/rule/catalog.py`, generated `docs/rules.md`, and docs-pillar tests
left `.gruff-py.yaml` with the stale rule in both `selection.rules` and
`rules:`. Focused rule/docs tests passed, but full `uv run pytest` failed
`tests/unit/config/test_gruff_py_yaml_registry_coverage.py` because the dogfood
config must mirror `RuleRegistry.defaults()`.

When adding or removing a built-in rule, grep and update `.gruff-py.yaml`
alongside the catalog, generated docs, fixtures, and focused rule tests before
running broad verification.

**Recurrence 2026-10-17:** The M02 f-string pilot removed the rule's settings and selection but left its sole `modernisation` pillar in `selection.pillars`. Full pytest failed `test_repo_yaml_lists_every_pillar_in_catalog_order` in `tests/unit/config/test_gruff_py_yaml_registry_coverage.py`. Retiring a pillar's last rule also removes that pillar from the mirrored selection; the schema's pillar enum remains unchanged. Run the whole registry-coverage test before full pytest. The pilot also corrected formatter drift before its final proof.

**Recurrence 2026-10-17, remaining M02 retirements:** A broader run found five stale expectations: the security count, generated Markdown settings, retired-rule prose, committed generated docs and a different heuristic's documentation shape. Read count-only assertions and generated prose as well as literal rule IDs. Preserve config, suppression, calculation and shared-rule controls with surviving representatives; rerun the original failing selection.

The full native preflight then rejected four historical rule IDs and its documentation mutation control: historical prose must say "retired" or "removed" and a numeric version on the same line. Mark the actual retirement as 0.6.0 rather than deleting useful history or weakening scripts/preflight-checks.sh (search: phantom). The corrected original gate reports All 13/13 checks passed, including seven rejected documentation mutations.

## Lesson: include surrounding delimiters when pruning catalogue literals

**Created:** 2026-10-17
**Decision changed:** Remove an entire catalogue entry, including grouping parentheses, and parse every prospective Python edit before applying it.
**Trigger phase:** ACT
**Caught at:** VERIFY

**Prevention:** An AST constant's span ends at its last string token, before optional grouping parentheses. Include the delimiters and entry comma when removing metadata. Keep syntax validation ahead of source writes.

M02's in-memory draft left two closing parentheses after removing the Halstead and maintainability provenance strings. `ast.parse` rejected it before a source write. Corrected spans removed the entries; `src/gruffpy/rule/catalog.py` (search: `_FORMULA_PROVENANCE`) retains cyclomatic provenance. Ruff also caught two long preserved fixture literals and an import-group gap. Splitting the literals kept their source bytes, and the native fixture and calibration checks were rerun.

## Lesson: Inspect each item's body before bucketing tests for bulk deletion

**Created:** 2026-05-24
**Incident:** During a test-suite audit, the agent grepped for `def test_definition` across `tests/unit/rule/**/test_*_rule.py`, got 32 matches, and recommended deleting all 32 as "trivial duplicates of catalog membership tests". When the user authorised the deletion, the agent paused to read each body before deleting and discovered the group split cleanly into:

- 17 plain `assert d.id == "<literal>"` (truly trivial, redundant with `tests/unit/rule/test_catalog.py::test_no_concrete_rule_class_is_omitted_from_catalog`).
- 15 `test_definition_uses_default_thresholds` variants that pinned non-trivial default threshold values — e.g. `tests/unit/rule/size/test_class_length_rule.py` pinned `{"warning": 1000, "error": 1000}` and `tests/unit/rule/complexity/test_npath_complexity_rule.py` pinned `{"warning": 200, "error": 500}`. Those 15 were the only tests pinning the public default thresholds; silently deleting them would have removed the drift guard.

The agent had to interrupt the bulk delete and ask the user which bucket they meant, instead of charging ahead with a 32-test wipe that the recommendation had already framed as homogeneous.

When proposing a bulk action (delete, rename, refactor) over a group identified by a `grep` of name patterns, read each matched body before recommending the action - the matching name is a proxy for "items are equivalent", and only the body proves it. This is the same family as the dead-code lesson (`feedback_read_before_dead_code_claims`) and the runtime-vs-grep lesson above: a name pattern, a count, and a directory listing are all proxies; the artefact's body is the contract.

## Lesson: Reproduce Click option-parsing claims with CliRunner before reasoning about them

**Created:** 2026-05-24
**Incident:** While triaging PR review feedback that flagged `gruff-py analyse
--baseline src` as ambiguous, the agent first reasoned about Click's
`is_flag=False, flag_value=...` semantics and concluded the bot was right.
The reasoning was correct, but in a parallel session the agent had to
double-check whether removing one helper would break the `--baseline-then-path`
case for any other call site. The actual proof came from a few lines of
`CliRunner`:

```
argv=['--baseline', 'src']          -> "paths=() baseline_path='src'"
argv=['--baseline', 'src', 'tests'] -> "paths=('tests',) baseline_path='src'"
```

That same six-line reproduction also verified the fix
(`['--baseline-path', 'baseline.json', 'src']` keeps `src` as a positional) and
caught a regression test that needed updating, all in under a minute.

When a review (bot or human) makes a CLI behaviour claim - "this option
consumes the next argument", "this flag corrupts JSON stdout", "this combo
returns the wrong exit code" - drive the verification with `click.testing.CliRunner`
before debating Click's grammar. The matrix runs in seconds, the result is
unambiguous, and the same harness is reusable as a regression test.

## Lesson: Count registered rules from the runtime registry, not by grepping `_entry(`

**Created:** 2026-05-24
**Incident:** While double-checking PR review feedback that flagged a
README/`docs/rules.md` rule-count mismatch, the agent ran
`grep -c "_entry(" src/gruffpy/rule/catalog.py`, got `117`, and concluded the
README (which says 117) was right and `docs/rules.md` (which says 116) was the
stale one. Running `RuleRegistry.defaults().all()` then reported only 116
registered rules. The 117th grep hit was the function definition
`def _entry(factory: RuleFactory)` at the top of the file, not a rule
registration. The agent had to retract the verdict to the user.

When verifying catalog/registry counts, drive from the actual runtime state -
`uv run python -c "from gruffpy.rule.registry import RuleRegistry; print(len(list(RuleRegistry.defaults().all())))"` -
not from raw `grep` of a constructor name, because the function or class
*definition* will also match. Anchored grep such as `^    _entry(` works too,
but the registry-driven check is the source of truth and survives any
catalog-layout refactor.

## Lesson: Static rule catalog scans must exclude support protocols

**Created:** 2026-05-20
**Incident:** While replacing a dynamic `importlib.import_module()` scan in
`tests/unit/rule/test_catalog.py`, the first static `*_rule.py` source scan
included `src/gruffpy/rule/project_rule.py` and reported
`ProjectRuleProtocol` as an omitted concrete rule. Focused verification caught
the false positive before broader checks.

When converting dynamic rule discovery to source scanning, explicitly exclude
support contract modules such as `project_rule.py` and keep the predicate tied
to concrete rule implementation files, not just filename suffixes.

## Lesson: Suppression directives need a `--` rationale suffix or docs.ignore-directive-reason fires

**Created:** 2026-05-25
**Incident:** After clearing ten test-quality advisories with inline
`# gruff: disable-file=<rule-id>` / `disable-next=<rule-id>` directives in
`tests/integration/test_cli_smoke.py` and `tests/unit/reporting/test_reporters.py`,
the next `uv run gruff-py analyse src tests --fail-on advisory` run reported
three `warning`-severity findings from `docs.ignore-directive-reason` complaining
that suppression directives were "used without a reason." Evidence anchors:
`src/gruffpy/rule/docs/ignore_directive_reason_rule.py` (search: `class IgnoreDirectiveReasonRule`)
shows the rule body and `docs/rules.md` (search: `## Suppressing Findings`)
documents the `--` / `-` / second-`#` reason delimiters the rule expects.

When adding any `# gruff: disable...` directive, always append a short
rationale after `--` on the same comment, e.g. `# gruff: disable-file=test-quality.eager-test -- smoke tests assert many invariants per call.`
The dogfood gate ships this rule by default, so suppressions without rationale
look "clean" locally but fail CI's `--fail-on advisory` step. This applies
symmetrically to `disable`, `disable-next`, and `disable-file`.

**Related trap, 2026-11-22:** An explanatory comment in `src/gruffpy/suppression/filter.py` used the `gruff:` marker in backticks. The edit hook returned `Malformed gruff suppression comment.` Python comments reserve that marker for actual directives. `src/gruffpy/suppression/parser.py` (`_parse_comment`) looks for it anywhere in the comment, including inside backticks. Use “native suppression” when explaining how a directive affects a finding.

## Lesson: Quote YAML boolean-like strings in dogfood option defaults

**Created:** 2026-05-31
**Status:** historical
**Reason:** ADR-029 retired `naming.boolean-prefix` and its
`acceptedBooleanNames` option in 0.6.0 (`7f146cc`). Quoting YAML 1.1
boolean-like scalars still applies to every string-list default in `.gruff-py.yaml`.
**Incident:** While adding the `naming.boolean-prefix` `acceptedBooleanNames`
option, `.gruff-py.yaml` initially listed `yes` unquoted. PyYAML parsed it as
the boolean `True`, so `tests/unit/config/test_gruff_py_yaml_registry_coverage.py`
(search: `test_repo_yaml_options_match_definition_defaults`) failed even
though the rule exposed the intended
string default. The fix was to quote the entry as `"yes"` in `.gruff-py.yaml`.

When adding string-list defaults to `.gruff-py.yaml`, quote YAML 1.1
boolean-like scalars such as `yes`, `no`, `on`, and `off`. The registry coverage
test is the right proof because it compares parsed config values against
`RuleDefinition.default_options`, not raw text.

## Lesson: Tick task checkboxes when the proof passes, not during later cleanup

**Created:** 2026-05-31
**Incident:** After rerunning `scripts/preflight-checks.sh`, the agent reported
the worktree was clean but left the completed config-ignore-authority and
check-ignore milestone task with unchecked verification-gate boxes. The checks had passed in-session, but
the durable task state still said they were incomplete, forcing a later audit
and correction.

When a task file contains a checkbox for a command, evidence item, or exit
criterion, update that checkbox immediately after the proof passes. Before
final response, scan completed task files in the active task directory for
remaining `- [ ]` entries and either tick them with current evidence or explain
why the task is not actually complete.

## Lesson: Keep self-check regression fixtures invisible to unrelated rules

**Created:** 2026-06-10
**Incident:** Running `scripts/preflight-checks.sh` after rule false-positive
work failed only the Gruff self-check. The failures were in test fixtures, not
runtime code: the maintainability-index rule test
`test_lower_threshold_means_worse_mi_is_threshold` (deleted with that rule in
`7f146cc`) had an inline comment that looked like commented-out code,
`tests/unit/rule/sensitive_data/test_database_url_password_rule.py` (search:
`test_placeholder_password_skipped`) omitted parametrized ids, and the same
test assembled a complete secret-bearing database URL literal for a negative
case. The fix was to remove the code-shaped comment, add explicit `ids=`, and
build the URL fixture by concatenating the credential field instead of putting
the whole URL in one raw source string.

When editing regression fixtures for one rule, run the project dogfood check
before final preflight and inspect cross-rule fixture shapes. Negative fixtures
should still avoid complete secret-like literals, code-shaped comments, and
anonymous parametrized cases unless the test is explicitly exercising that rule.

## Lesson: When tool output lags or duplicates, re-establish ground truth before editing — never edit against a stale read, never confabulate the contents of output you do not have

**Created:** 2026-05-31
**Incident:** During an M07 session the harness began returning tool results
**delayed and duplicated** — later batches contained file-read content that did
not match the file on disk. The agent issued an `Edit` to
the `test-quality.magic-number-assertion` rule module (deleted in `7f146cc`) based on a
*hallucinated* failing test (no such test existed; dogfood showed `0` findings
and `git grep '\.count\s*=='` over `tests`/`src` returned nothing), and five
further test-file edits failed `String to replace not found` because they
targeted stale read content. Worse, the agent then told the user the file had
"ballooned to 3000+ lines" — a detail it had **no tool output for** and
fabricated. Ground truth recovered only via cache-independent checks:
`md5sum <file>` vs `git show HEAD:<file> | md5sum` matched, `git status --short`
showed only the pre-existing dirty files, and `wc -l` matched HEAD. Net on-disk
change was zero; the "corruption" was lag, not damage.

When tool results arrive late, out of order, or duplicated, stop issuing
mutations and re-establish ground truth with checks that do not depend on a
possibly-stale read: `git status --short`, `md5sum` against
`git show HEAD:<path>`, `wc -l`, and a fresh `git diff --stat`. Two hard rules
follow. (1) Never run an `Edit` whose `old_string` came from a read you cannot
currently trust — re-Read or restore from HEAD first. (2) Never describe the
contents, size, or shape of tool output you did not actually receive; if a
result did not arrive, say "no output received", do not invent one. Fabricating
output detail is CLAUDE.md hallucination red-flag #4 ("looks like", "probably")
in its most dangerous form — a confident claim with zero evidence. Prefer
full-file `Write` over surgical `Edit` for recovery work, since a replayed
`Write` is idempotent while a replayed insert is not.

## Lesson: Posture map tests must move with rule catalogue additions

**Created:** 2026-06-02
**Incident:** While removing `security.dependency-unpinned-version`, focused
security verification failed in
`tests/unit/rule/test_reviewer_verification_posture.py` (search:
`_SENSITIVE_DATA_POSTURE`) because the M06 sensitive-data rules had been added
to `RuleRegistry.defaults()` but not to the reviewer-posture expectation map.
The security deletion itself was correct; the stale posture map blocked the
proof until `sensitive-data.gcp-service-account-key` and
`sensitive-data.url-credentials` were added to the expected posture.

When adding or deleting a default-enabled rule, update both catalogue/count
surfaces and any posture map that asserts whole rule families. Run
`uv run pytest tests/unit/rule/test_reviewer_verification_posture.py` with the
rule-family tests, not only the new rule's focused test, before considering the
catalogue stable.

## Lesson: Module-scope invalidation walks must cover nested statement blocks

**Created:** 2026-06-10
**Status:** historical
**Reason:** 0.7.0 deleted the module-constant collector with its last consumer,
`security.variable-import` (`.goat-flow/learning-loop/decisions/ADR-029-rules-wrong-more-often-than-right-are-retired.md` (search: `## Security rules deleted in 0.7.0`)).
The single-assignment principle still applies to any module-scope allowlist.
**Incident:** PR #6 review (Cursor Bugbot) flagged that the security node helper's
`module_string_constants` collector gathered ALL-CAPS constant candidates from
top-level `tree.body` statements but only invalidated on `global` and `del`,
so a rebind nested in a module-level `if` or `try: import ... except
ImportError` block left a stale candidate propagating. The paired repro showed
`security.sql-concatenation` returning zero findings for `TABLE = "users"`
plus a conditional `TABLE = load_table_name()` rebind feeding
`cursor.execute(f"SELECT * FROM {TABLE}")`, because
`is_fixed_string_expression` resolved the f-string through the stale constant.
The same review round refuted a sibling bot claim (async `def _` escaping the
dead-code prefilter) by running the regex live, so each claim was repro-tested
before accepting or rejecting it. Fixed by walking module scope with
function/class/lambda bodies pruned and invalidating every Store-context
ALL-CAPS name outside its recording assignment (search:
`_module_scope_rebound_names`).
`security.sql-concatenation` was retired in 0.6.0 (ADR-029), and the
collector's last consumer, `security.variable-import`, was deleted in 0.7.0.

When an allowlist depends on "single assignment at module scope", iterating
`tree.body` alone is not single-assignment proof: rebinds hide in nested
module-level blocks, loop targets, tuple unpacking, and walrus expressions.
Pair the collector tests with nested-rebind fixtures and keep a function-local
shadow fixture proving scope pruning still propagates legitimate constants.

## Lesson: `except tokenize.TokenError` is not enough, and one site is never all sites

**Created:** 2026-06-11
**Incident:** PR #6 review (Cursor Bugbot, rated Low) noted
`waste.commented-out-code` returned zero comments when `tokenize` raised
`TokenError`. Double-checking escalated it twice. First, the tokenizer raises
`IndentationError` (a `SyntaxError`, not a `TokenError`) on bad dedents, and
source-text scanners run on unparseable files, so a single file like
`def f():\n    pass\n  bad = 1` crashed the entire `gruff-py analyse` run with
an uncaught traceback - the registry has no per-rule exception isolation.
Second, fixing the rule did not fix the crash: the new integration test,
`tests/integration/test_cli_smoke.py` (search: `test_analyse_parse_error_exits_2_even_with_fail_on_none`),
still failed because
`src/gruffpy/suppression/parser.py` (search: `_comment_tokens`) and
`src/gruffpy/source/comment_scanner.py` (then `rule/docs/_comment_scanner.py`) had copies of the same narrow
`except tokenize.TokenError`. All three now catch
`(tokenize.TokenError, SyntaxError)` and keep tokens collected before the
failure.

When fixing an exception-handling gap, grep for every other call site of the
same API (`generate_tokens`) before declaring the fix done, and verify with an
end-to-end repro (real CLI on a broken file), not only the unit test of the
site you first fixed - the unit test passed while the CLI still crashed.

## Lesson: Mirror Load-context guards across every reference-recording visitor path

**Created:** 2026-06-11
**Incident:** PR #6 review round 4 (Cursor Bugbot) flagged that
`src/gruffpy/rule/design/single_implementor_protocol_rule.py` (search:
`def visit_Attribute`) recorded every attribute node as a value reference
while `visit_Name` required `ast.Load`. Repro: a monkeypatch-style store
target `rendering.Renderer = FakeRenderer` cleared the single-implementor
finding (1 finding without the file, 0 with it) even though it binds an
attribute *named* like the abstraction without referencing it. Fixed by
mirroring the `Load` check in `visit_Attribute`; the loaded inner chain
(`a.Renderer` in `a.Renderer.x = 1`) still counts via `generic_visit`, and
`del module.X` stops counting. The bot's companion claim that leaf matching
in `_is_matching_name` is a co-culprit was declined: leaf matching is the
deliberate no-import-resolution evidence model and errs in the
finding-suppressing direction.

When a `NodeVisitor` counts references, every recording path (`visit_Name`,
`visit_Attribute`, any future handler) must apply the same `expr_context`
discipline. Pair a store-target fixture with a load-usage fixture
(`tests/unit/rule/design/test_single_implementor_protocol_rule.py`, search:
`attribute_store_target_alone_still_flags`).

## Lesson: Resolve relative Markdown links after moving or rewriting plans

**Created:** 2026-07-11
**Incident:** While rebuilding the `0.5.0` plan tree, the agent moved the
cross-implementation baseline proposal to backlog and linked it to the related
`0.7.0` M03 using a plausible remembered filename,
`M03-baseline-v2-count-based-suppression.md`. The real file was
`M03-baseline-file-count-redesign-v0.4.0.md`. The plan structure and milestone
counts passed, but the explicit link-target verification failed and forced a
correction.

After moving, renaming, or rewriting planning/docs files, enumerate Markdown
links and resolve each local target relative to the file that contains it. A
milestone number or remembered title is not a path contract; list the target
directory and verify the exact filename. Run this alongside stale-old-name
greps so both dangling new links and forgotten old references are caught.

## Lesson: A version check must identify the executable path

**Created:** 2026-07-11
**Incident:** During the same plan verification, the agent checked the
project-local goat-flow binary and observed `1.12.1`, then wrote a
plan assumption that the “goat-flow binary/config” agreed. The final command
audit ran `goat-flow --version` and exposed a different global executable on
`PATH` reporting `1.13.0`; `command -v goat-flow` resolved it outside the
project. The earlier version value was accurate for one binary but the generic
claim was false.

Whenever a repository can have project-local and global copies of a tool,
capture both the executable path and version in the same check. Compare the
concrete binary used by verification with the repository's declared/configured
version; do not collapse a project-local Node binary, `uv run tool`, and a PATH
global into one unnamed “tool version”.

## Lesson: Grep the sibling port's source before claiming cross-implementation divergence

**Created:** 2026-07-12
**Incident:** A plan critique rated the 0.5.0 dashboard non-loopback guard a
"py-only family CLI divergence", leaving sibling behaviour at INFERRED. An
external cross-review then read the sibling source: gruff-go already ships the
identical guard, so the finding's direction was wrong — py was converging with
go, and gruff-php was the actual divergent port. All five ports are checked
out side-by-side in the workspace; the correction was one grep away the whole
time.
**Evidence:** In the sibling repository gruff-go, internal/dashboard/server.go (search: "allow-public") -
refuses non-loopback hosts unless `--allow-public` and warns on override;
in gruff-php, src/Cli/Dashboard/DashboardCommand.php (search: "DEFAULT_HOST") -
binds any `--host` with no guard.

Before asserting any cross-port parity or divergence claim (in reviews,
critiques, or plan premises), grep the named sibling repo's source in the
workspace and cite the anchor. Never leave a divergence claim at INFERRED when
the sibling checkout is locally readable.

## Lesson: Focused selectors and precedence tests must expose every promised branch

**Created:** 2026-07-12
**Incident:** During request-accessor taint verification, the exact focused
command initially passed while deselecting the collision-negative matrix because
its test name lacked the selector anchor. The first sanitiser-precedence control
also passed for the wrong reason: conservative unknown-call handling already
made its wrapper untainted, whether or not the allowlist ran first. A follow-up
literal-receiver control had no stable call target for allowlist matching. The
final proof used the same resolvable accessor expression twice—tainted without
an allowlist and untainted with its leaf allowlisted—and named every positive
and negative case so the focused command selected them.

Before accepting a focused gate, compare its selected/deselected counts with the
promised matrix and make every required group share the selector anchor. For
branch-precedence behavior, include paired control and treatment assertions on
the same input, choose a call target the matcher can actually resolve, and make
sure reversing or removing the precedence branch fails the test.
