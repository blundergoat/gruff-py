# Using gruff-py As A Coding-Agent Hook

gruff-py is built to govern code produced by a coding agent before a human
reviewer is asked to sign off on it. In that loop, the useful gate is the
agent's changed code, not every historical finding in the repository.

## Preferred Hook Contract

Use `hook` when an editor or coding-agent PostToolUse hook wants one stable JSON
shape without per-analyzer logic:

```sh
uv run gruff-py hook src/foo.py \
  --format json \
  --changed-ranges "12-40,88-90"
```

`hook` emits `contractVersion: "gruff.hook.v2"`. Because the hook's own
`--fail-on` defaults to `none`, findings stay advisory unless the caller opts
into a gate:

- **Exit `0`** — analysis completed and nothing reached the requested gate.
- **Exit `1`** — an explicit gate tripped: `--fail-on <severity>` (at or above
  that severity and `--min-confidence`), `--fail-on-new` (any unreviewed finding
  under `--baseline`, including `new`, `collision`, and `notEligible` secrets,
  or any finding beyond the base count in a Git comparison), or
  `--fail-on-diagnostics` (any diagnostic).
- **Exit `2`** — the analysis could not run.

Every hook finding carries `scope`, normalized threshold metadata (`measured`,
`threshold`, `unit`, `direction`), and non-null `remediation`. The envelope also
includes `suppressed.count`, `ignored.paths`, and `config.schemaOk` /
`config.error` for config failures.

`suppressions` starts with one row per configured `sensitiveExclusions` entry,
in configuration order: `rule`, a single `path` string, `symbol` (always
present, `null` when the entry names none), `reason`, and `suppressed`. This
differs from `analyse` and `summary` — which publish `index` and a `paths` array
and omit `symbol` when unset — so a `gruff.analysis.v3` consumer cannot read
hook suppression rows unchanged. A configured row with `suppressed: 0` matched
nothing; it records that the exclusion is active, not that it hid a finding.

After the configured rows, `suppressions` includes the analysis run's audit rows
carrying a `source` label: `source: "built-in"` for files skipped by the shared
test, fixture, and example exclusion across security and sensitive-data rules,
`source: "inline"` for honoured third-party suppression comments, and
`source: "duplicate"` for merged duplicate dynamic-import claims.

`--changed-ranges` scopes `hook` at the finding's own reported span: a finding is
returned when its `line..endLine` intersects a changed range, and whole-file or
class-level aggregate findings are reported only when newly introduced versus a
`--baseline` / `--diff` base. This is hunk granularity — it does **not** widen a
changed range to its enclosing declaration the way `analyse --changed-scope
symbol` does, so a finding on an untouched line inside an edited symbol is
counted in `suppressed.count` rather than returned. Use `analyse --changed-scope
symbol` when you want whole-symbol attribution instead.

Use `--baseline <path>` with a `gruff.baseline.v4` file from
`analyse --generate-baseline`. A v3 file also loads. The hook names the format it
read in `run.baseline.schemaVersion`, and reports `baseline-review-required` when
a v3 review of a shown finding [has to be checked again](../UPGRADING.md#upgrade-a-python-v3-baseline). To compare against Git, use `--diff <ref>` for
a named base, `--diff working-tree` or `--diff staged` for `HEAD`, or
`--diff unstaged` for the index. A staged run refuses a file that also has
unstaged edits, including a file recreated after its deletion was staged. Before the first commit, a staged scan treats all findings in
staged files as new. Keep the checkout and index stable until the hook exits
so the changed lines, source files, and comparison base describe the same edit.
Unless you also pass `--changed-ranges`, Git comparisons check only files that
Git reports as changed. `--diff <ref>` and `--diff working-tree` also check
untracked files, but skip those that Git ignores, even if you name them or pass
`--include-ignored`. Run the hook separately inside a submodule or another
nested Git repository. `--diff <ref>` and `--diff working-tree` also skip rules
that need the whole project, such as `design.single-implementor-protocol`. Run
the hook without `--diff` for those.
Git comparisons apply the working tree's `.gitignore` rules to both scans,
including rules above a nested package. They keep findings beyond the base occurrence count
and publish them with `baselineStatus: null`.

While merge conflicts remain, `--diff unstaged` checks each conflicted file in
full. `--diff staged` exits with code 2 and names the files, because Git has no
single staged version of them. Both apply to `analyse` and `hook`.

`--diff -` reads a unified patch from stdin and reports findings on changed
lines. In a nested package, use `git diff --no-relative -- .` to limit the
patch to that directory and keep repository-relative names. This works even
with `diff.relative=true`. Gruff also accepts paths relative to the directory
where you launched it. When a path exists there, Gruff compares the patch's
new blob IDs with files on disk and in the Git index under both roots.
If neither root matches a blob, it counts surviving destination files.
Ties go to the repository root. Gruff then keeps only paths in the selected project.

If your Git config sets `diff.mnemonicPrefix`, add `--src-prefix=a/ --dst-prefix=b/` before `-- .`.
A patch with Git's `i/` and `w/` style prefixes exits `2`. So does a reversed patch from `git diff -R`.
Plain unified patches without `diff --git` headers use project-relative paths. A valid empty patch selects no lines. Only added lines count as changed. A change that only deletes lines marks the line above it, and a file Git shows as binary counts in full. When piping a patch, check the
producer's exit status (for example, with Bash `set -o pipefail`) and analyze
the checkout used to generate it. With a piped patch, use
`--fail-on <severity>` to gate the reported findings. `--fail-on-new` with
`--diff -` exits 2 because that gate needs a comparison base. For new-only
gating, run the hook with a Git comparison or with `--baseline`. A baseline
gates on `new`, `collision`, and `notEligible` findings, and secrets are
`notEligible`. Record a reviewed secret in `sensitiveExclusions` with a reason.

With `hook --diff -`, whole-file findings such as `size.file-length` appear for
files that the patch adds, renames or copies. They stay hidden for files that it
only edits, because a patch cannot show whether such a finding is new.

A valid suppression comment with an unknown rule ID produces a
`suppression-unknown-rule` warning. Use `--fail-on-diagnostics` to block on it.

Consumers can discover the supported flag names and ordering once:

```sh
uv run gruff-py hook --capabilities --format json
```

Use `hook --exclude-rule <rule-id>` when an agent harness needs execution-level
rule exclusion in the hook payload. The flag accepts comma-separated and
repeated values, and excluded rules do not run for that hook invocation.

### Check that edits are scanned

These steps are for the GOAT Flow edit hook, checked with version 1.22.0 and
gruff-py `0.9.0`. Install GOAT Flow in the project first. Without it,
`hooks enable` exits with code 0 but only saves the setting, so no edit is
scanned.

The hook also needs a `.gruff-py.yaml` and an executable. From the project root,
run:

```bash
uv add --dev gruff-py
.venv/bin/gruff-py init
npx @blundergoat/goat-flow@1.22.0 hooks enable gruff-code-quality
```

`init` stops if `.gruff-py.yaml` already exists. Settings in `pyproject.toml` are
not enough, because the hook looks only for the YAML file. It finds
`.venv/bin/gruff-py` without further setup. To use another copy, set
`GRUFF_PY_BIN` to its full path before you start the agent. The hook does not
fall back to `.venv/bin` if that path is wrong.

To test the setup, save the first version of `test_delivery.py` from the
[README example](https://github.com/blundergoat/gruff-py/blob/main/README.md#try-it-on-a-passing-test).
First, scan it without the hook:

```bash
.venv/bin/gruff-py hook test_delivery.py --fail-on warning --min-confidence medium
```

The JSON shows `"analysedFiles": 1` and a `test-quality.mock-only-test` warning on
line 8. The exit code is 1 because a warning reaches the threshold. Exit code 2
means the scan failed, and `diagnostics` says why.

Then have the agent save the same file. GOAT Flow sends Claude Code a message
that includes:

```text
- [test-quality.mock-only-test] test_delivery.py:8 [warning] Test 'test_it' only exercises mocks - no real code is called.
```

Call `deliver` in the test, as the README shows, and that line disappears. The
command above still exits with code 1, because `deliver` has no docstring and
that is a warning too. Look for the rule you fixed, not only the exit code.
pytest also fails until you fix `deliver`. The hook never runs the test.

The GOAT Flow hook exits with code 0 in every case below, so read the message:

| What the agent receives | What happened |
| --- | --- |
| Lines that start with a rule in brackets | The edit was scanned and has findings. |
| `UNAVAILABLE` with `analyzer-config-missing` | No `.gruff-py.yaml` covers the file. Run `init`. |
| `UNAVAILABLE` with `analyzer-binary-missing` | No executable was found, or `GRUFF_PY_BIN` is wrong. |
| Nothing | The scan was clean, or the hook did not run. Save the weak test to find out which. |

These messages come from replaying edits through the hook's Claude Code adapter.
They show what the hook sends, not that an agent read it. To check your own
agent, have it save the weak test in a new session and ask what feedback it
received.

## Report size crossings

Check `hook --capabilities` for `supports.sizeBandCrossings` and use the
option in `flags.sizeBandCrossings`. Existing commands keep their behaviour.

```bash
uv run gruff-py hook --report-size-crossings --diff working-tree --fail-on warning --min-confidence medium .
```

This compares the working tree with `HEAD`. Use `--diff <ref>` to select a
single, unambiguous commit. Both modes include untracked files within the
requested paths unless Git ignores them. The hook reports an already oversized function once when
its length moves from below 1.5 times the `size.function-length` limit
to that boundary or above. Both measurements must use the same limit
and match the same declaration in the changed scope. Functions that share a
name in one file are matched in order, but only if both versions have the same
number of them. Otherwise the hook reports no crossing for that name.
Growth within a band adds no finding. First violations follow the usual rules.

Use this option without `--baseline` or `--fail-on-new`. Staged, unstaged,
stdin, range and mixed selectors are unsupported. An invalid request or
unusable Git base exits with code 2. A crossing keeps its severity and
confidence. It exits with code 0 by default or 1 when the gate blocks it.

## Gate The Changed Region With Analyse

Use changed-region flags with ordinary `--fail-on`. gruff-py filters findings
first, then applies the severity threshold to the retained findings:

```sh
# Exact line ranges from an editor or agent payload.
uv run gruff-py analyse src/foo.py \
  --changed-ranges "12-40,88-90" \
  --changed-scope symbol \
  --no-baseline \
  --format json \
  --fail-on warning

# Current working-tree diff.
uv run gruff-py analyse . \
  --diff=working-tree \
  --changed-scope symbol \
  --no-baseline \
  --fail-on warning

# Piped unified diff, limited to the current directory.
git diff --no-relative -- . | uv run gruff-py analyse . \
  --diff - \
  --changed-scope symbol \
  --no-baseline \
  --format json \
  --fail-on none
```

`--changed-scope symbol` keeps findings in a changed declaration even when the
finding's primary line is outside the edited hunk. `--changed-scope hunk` is
stricter and keeps only findings whose reported location intersects the changed
lines. Under `symbol`, whole-file and class-level aggregate findings are attributed to
their anchor line or header (such as file line 1 or the class declaration), so
an edit elsewhere in the file or class suppresses inherited aggregate debt. JSON
changed-region runs publish the excluded count at `summary.suppressedFindings`
and `diff.filteredFindings` so hooks can show how much same-file debt was left
non-blocking.

For CI workflows that must preserve whole-file aggregate signal on pull-request
diffs, run a full scan or a companion `--changed-scope hunk` scan. Full scans
still report every file-wide finding; hunk scans still use the finding's
reported span, so file-spanning findings remain visible when any changed line
intersects that span.

`--fail-on none` turns off the severity gate, so findings alone never make the
command fail. It does not send the findings anywhere. In an edit hook, the
adapter that runs gruff-py passes them to the agent, as
[the steps above](#check-that-edits-are-scanned) show. CI or a hard agent
verification step should use `--fail-on warning` or `--fail-on error`.

## Do Not Baseline Agent Output

Pass `--no-baseline` for local agent governance. A default
`gruff-baseline.json` is useful when adopting gruff on a legacy codebase, but it
can hide the finding the agent just introduced. The agent loop should make the
agent fix its own changed-region findings instead of suppressing them as known
debt.

Use baselines deliberately for adoption audits and branch-review workflows, not
as the default local hook policy.

## Respect Ignored Paths

`paths.ignore` is authoritative for directory scans, explicit file operands, and
diff/changed-region scans. A matching path emits no findings and appears in JSON
`paths.details` with the source and matched pattern.

Hooks can check scope without running analysis:

```sh
uv run gruff-py check-ignore --format json src/app.py generated/out.py
```

`check-ignore` shares the same engine as `analyse`, so its verdict matches what
the analyzer will skip.
