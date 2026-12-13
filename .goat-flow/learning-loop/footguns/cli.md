---
category: cli
last_reviewed: 2026-12-13
---

## Footgun: Click optional-value options + variadic positionals stay tempting

**Status:** active | **Created:** 2026-05-24 | **Evidence:** ACTUAL_MEASURED
**Tags:** hallucination-risk: high

The underlying Click pattern - declaring an option with `is_flag=False,
flag_value="..."` so a bare `--option` falls back to a default value - is
unambiguous on its own, but combines disastrously with a variadic positional
argument: the next token is always consumed by the option even when the user
meant it as a positional. The 0.1.1 occurrence used `_optional_path_option`
for `--baseline` and `--generate-baseline` and was reproduced empirically with
`CliRunner` before being removed. Evidence anchors:
`src/gruffpy/cli_options.py` (search: `def _path_option`) shows the replacement
helper and `tests/integration/test_cli_smoke.py`
(search: `test_cli_analyse_baseline_option_conflicts_are_diagnostics`) covers
the new mutex contract.

Before adding any new Click option with optional value semantics (`is_flag=False,
flag_value=...`), check whether the command takes a variadic positional. If it
does, prefer splitting into a pure boolean flag plus a separately-named
required-value option (e.g. `--foo` flag + `--foo-path PATH`) and add a
`CliRunner` test that exercises the `--option-then-positional` shape.

The trap recurred on 2026-11-22 in PR #10. On a temporary copy, `gruff-py
analyse --generate-baseline target.py` replaced the Python operand with JSON.
`_AnalyseCommand.parse_args` in `src/gruffpy/cli_options.py` now supplies the
conventional destination for the bare flag before Click consumes operands.
`--generate-baseline=PATH` supplies a custom destination in the same token.
The two forms are covered in `tests/integration/test_cli_smoke.py`.

That fix went too far: on 2026-11-26 the gruff-spec `cli` and `hook` suites
failed because `--generate-baseline reviewed-baseline.json`, the family
spelling, scanned the JSON name as a path and exited 2. A next word ending in
`.json` is now read as the destination; any other word stays a scan target
(`tests/integration/test_cli_smoke.py`, search:
`test_cli_baseline_flag_writes_the_json_file_named_next`).

## Footgun: A rejected source path can break its own JSON diagnostic

**Status:** active | **Created:** 2026-11-22 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Keep path resolution out of later scan steps once discovery rejects an operand, and omit unpublishable diagnostic locations.

Running `analyse --format json loop.py` on a self-referencing `loop.py` symlink exited 1 with no output. Discovery rejected the operand, then the scan scope calculation tried to resolve it again. Treat such a scan as partial and let the JSON report carry the diagnostic even when the missing input has no project-relative location.

The runner makes the scope decision in `src/gruffpy/analysis/runner.py` (search: `def run_analysis`). The JSON writer uses the same permissive path projection for missing inputs as for requested inputs in `src/gruffpy/analysis/machine_contract.py` (search: `def analysis_payload`). The reproduction is in `tests/integration/test_cli_smoke.py` (search: `def test_cli_reports_a_symlink_loop_as_a_fatal_json_diagnostic`).

## Footgun: A patch line can look like a file header

**Status:** active | **Created:** 2026-12-04 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** When changing how `--diff`, `--since` or a piped patch is parsed, read each hunk's body by its line counts before checking for `---` or `+++` file headers.

Git prefixes each patch line with one marker, so a source line `++ x` prints as `+++ x` and `-- x` as `--- x`. Before 2026-12-04, gruff-py checked every line for a file header first. An added `++ x` line registered a file named `x`, and the file's later hunks were recorded under `x`, so their findings went unreported. The modes where gruff-py runs Git ask for zero context lines and had the fault too.

`parse_unified_diff` in `src/gruffpy/analysis/changed_region.py` (search: `if _did_consume_hunk_line(line, state, ranges_by_file):`) now reads an open hunk's body first. The regressions are in `tests/unit/analysis/test_changed_region.py` (search: `def test_added_line_that_looks_like_a_file_header_stays_in_its_file` and `delete-dash-three-context`).

## Footgun: Git config can change diff path prefixes

**Status:** active | **Created:** 2026-12-13 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Before changing or trusting how gruff-py reads Git diff paths, check the result with `diff.mnemonicPrefix` and `diff.noprefix` set.
**Trigger phase:** ACT
**Caught at:** VERIFY
**hallucination-risk:** high

**Prevention:** Do not assume Git writes `a/` and `b/` before diff paths. A plain `git diff` applies the user's Git config, and `diff.mnemonicPrefix` swaps those prefixes for letters such as `c/`, `i/` and `w/` (commit, index, work tree). Every `git diff` call whose patch gruff-py parses must pass `--src-prefix=a/ --dst-prefix=b/`. Test any change to diff-path parsing in a fixture repository with each option set. Before accepting a diff-scoped run that analysed 0 files as clean, read the raw `git diff` headers.

On 2026-12-13, manual QA of 0.7.0 at `4b9ff96` with Git 2.43.0 staged a shell-injection finding and set `diff.mnemonicPrefix` in the test repository. Git wrote `diff --git c/app.py i/app.py`. `hook --diff staged` analysed 0 files and exited 0 with no findings or diagnostics, and `analyse --diff=staged` and `analyse --diff=working-tree` also exited 0 with no findings. `main` at 0.6.0 gave the same `analyse` result, so the gap predates the hook's `staged` selector. With `diff.noprefix` set, Git wrote `diff --git app.py app.py` and the finding was reported.

`_strip_diff_prefix` in `src/gruffpy/analysis/changed_region.py` (search: `decoded.startswith("a/") or decoded.startswith("b/")`) removes only those two prefixes, so `i/app.py` matches no discovered file and the scan narrows to nothing. `changed_regions_from_git` in the same file (search: `def changed_regions_from_git`) builds the Git commands and passes no prefix option; the hook reaches it through `_hook_changed_regions` in `src/gruffpy/cli_hook.py`. The same check means a path whose first directory is `a` or `b` would lose that directory under `diff.noprefix`; that case was read from the code, not run. On 2026-12-13 no test set either option (search `tests/` for `mnemonicPrefix`).

Repaired later on 2026-12-13, uncommitted at the time of writing. The Git-backed modes now pass both prefix options (search: `_GIT_PATCH_OPTIONS`), so the user's config no longer reaches them; `test_git_diff_modes_ignore_the_users_prefix_setting` in `tests/unit/analysis/test_changed_region.py` covers all four modes. A patch piped to `--diff -` is still written by the user's own Git. `validate_stdin_patch` now refuses one whose `diff --git` header uses a mnemonic pair (search: `_MNEMONIC_PREFIX_PAIRS`) with exit `2` instead of passing it as clean. It reads only headers that name one file on both sides, so a patch whose every section is a rename still gets through unrecognised.

## Footgun: A relative Git patch can name the wrong project

**Status:** active | **Created:** 2026-12-13 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Test piped Git patches with a same-named file outside the package before changing how paths are rebased.
**Trigger phase:** READ

**Prevention:** From a nested package, pipe `git diff --no-relative -- .` to `analyse --diff -` or `hook --diff -`. The pathspec limits the scope and `--no-relative` keeps the package prefix even when Git sets `diff.relative=true`.

With Git 2.43.0, the same edit to `pkg/app.py` under `git diff --relative` and to the repository's `app.py` under `git diff` produced byte-identical patches. Both named `app.py`. In `pkg/`, the relative patch yielded zero files and exit `0`. The repository-relative patch for `pkg/app.py` reported the changed line and exited `1` with `--fail-on advisory`. Falling back to a local file when no prefix matches would wrongly select it for the repository-only edit.

`src/gruffpy/analysis/changed_region.py` (search: `def changed_regions_from_stdin`) treats Git headers as repository-relative and plain unified patches as project-relative. With `diff.relative=true`, Git emitted an empty patch for an edit outside the package. `tests/integration/test_hook_contract.py` (search: `def test_piped_git_patch_selects_only_the_nested_package`) uses `--no-relative` and checks for a Git header so the outside-only case exercises a real patch.

## Resolved Entries

## Footgun: cli.py routinely sits within 20 lines of the file-length error threshold

**Status:** resolved | **Created:** 2026-05-26 | **Resolved:** 2026-11-23 | **Evidence:** ACTUAL_MEASURED

Resolved by measurement on 2026-11-23. `size.file-length` has counted
substantive lines since `767a736` (2026-08-05), so docstrings, comments, and
blank lines no longer count. `src/gruffpy/cli.py` measured 839 against the
1000-line default and the dogfood self-check reported no findings, while
`wc -l` reported 1535 for the same file. A physical line count is no longer
the measurement. If cli.py nears the threshold again, reopen this entry and
measure with the rule's own counter:
`uv run python -c "import ast,pathlib; from gruffpy.rule.size.file_length_rule import _substantive_line_count; s=pathlib.Path('src/gruffpy/cli.py').read_text(); print(_substantive_line_count(s, ast.parse(s)))"`

`src/gruffpy/cli.py` (search: `class CliGroup`) is the project's Click entry
point and concentrates: the root command group, every subcommand handler
(`analyse`, `dashboard`, `init`, `list-rules`, `report`, `summary`,
`metric-calibration`, `completion`, `help`), the analyse/dashboard request
dataclasses, and a stack of internal helpers (`_analysis_request`,
`_run_analysis_for_cli`, `_maybe_prompt_to_init_config`, `_render_report`,
`_summary_payload`, `_summary_text`, etc.). Even small additive features tend
to land 10-20 lines of code here, which keeps the file within striking
distance of the `size.file-length` error threshold (currently 1000 — see
`src/gruffpy/rule/size/file_length_rule.py`).

Empirical evidence from 0.1.2: the M02 wave (CLI precedence helper +
`_AnalysisCliRequest` fields + per-command precedence wiring) pushed cli.py
to **1008 lines** and required extracting the helper into `cli_options.py`
to land under the threshold. The M03 wave (dashboard initial-state factory
+ `_resolve_config_dashboard_fail_on`) pushed cli.py to **1046 lines** and
required extracting both helpers and the dashboard request dataclass into a
new `src/gruffpy/cli_dashboard.py` module. The dogfood scan caught both
regressions before commit.

The trap recurred on 2026-07-16: a three-line dashboard port-ordering guard
made the 999-line file 1002 lines. Ruff, formatting, mypy, focused tests, the
full 3,080-test suite, and package build all passed; only the required dogfood
scan emitted `size.file-length`. Keeping the guard while removing two
non-semantic lines in the same validation area returned the file to the exact
1,000-line ceiling.

While the rule counted physical lines, the prevention was to check the line
count before adding code to cli.py and, within 20 lines of 1000, to extract
the new code to a subcommand module first. Ruff, mypy, and pytest all passed
while the dogfood scan slipped into exit code 1.

## Footgun: Optional-value `--baseline` / `--generate-baseline` consumed the next path

**Status:** resolved | **Created:** 2026-05-24 | **Resolved:** 2026-05-24 | **Evidence:** ACTUAL_MEASURED

Historical trap: `_optional_path_option` declared `--baseline` and
`--generate-baseline` with `is_flag=False, flag_value=DEFAULT_BASELINE_FILENAME`,
so `gruff-py analyse --baseline src` was parsed as
`paths=(), baseline_path="src"` and silently scanned `.` instead of `src/`. A
`CliRunner` reproduction in the same session printed
`"paths=() baseline_path='src'"` to confirm before the fix.

Resolved on 2026-05-24 by splitting both options into a pure boolean flag plus
a required-value path option: `--baseline-path PATH`, `--generate-baseline`
(flag, writes to `gruff-baseline.json`), and `--generate-baseline-path PATH`.
The helper `_optional_path_option` was replaced with `_path_option`
(`src/gruffpy/cli_options.py`, search: `def _path_option`). The active footgun
above keeps the broader trap (Click optional-value + variadic positional)
discoverable for future option work.

## Footgun: Interactive init prompt corrupted structured stdout

**Status:** resolved | **Created:** 2026-05-24 | **Resolved:** 2026-05-24 | **Evidence:** ACTUAL_MEASURED

Historical trap: `_maybe_prompt_to_init_config` wrote the `click.confirm`
prompt and the `_init_success_message` to stdout. When a user accepted the
prompt during `gruff-py analyse --format json` (or `report --format sarif`,
or `summary --format json`), the human-readable text was prepended to the
structured payload and broke downstream parsers. The prompt also fired
regardless of `--quiet`/`--silent` because it only consulted
`is_interaction_disabled` and TTY state.

Resolved on 2026-05-24 in `src/gruffpy/cli.py`
(search: `def _maybe_prompt_to_init_config`): the function now short-circuits
on `_state().should_suppress_output`, passes `err=True` to both `click.confirm`
and the success `click.echo`, and accepts an explicit `project_root` parameter
so dashboard callers point the prompt at the scanned project rather than
`Path.cwd()`.
