# Configuration

The default `docs.missing-return-doc` setting checks documented callables even when they return `None`. It also checks a test without a docstring if the test has parameters or raises an exception. Set the rule's `options.everyCallable` to `false` to check only documented public callables annotated to return a value.

gruff-py works without a config file. Configuration is only needed when you
want to ignore paths, select rules, adjust thresholds, or allow known safe
terms.

## Starting a project

Run `gruff-py init` to create `.gruff-py.yaml`. The starter lists ignored paths and the 16 accepted abbreviations. Rules inherit the installed defaults. Uncomment the `size.file-length` example to set a limit and severity together.

For an existing project, [review the upgrade instructions](../UPGRADING.md#refresh-your-config-after-upgrading) before running `init --force`. It keeps local ignores and settings that differ from current defaults, then lists each redundant setting it removed.

The command refreshes only a valid `.gruff-py.yaml`. It leaves malformed files and other config sources untouched. Migrate legacy YAML with `gruff-py migrate-config --output gruff-py.migrated.yaml`. Edit `[tool.gruff-py]` in `pyproject.toml` by hand.

## Precedence

The first matching source wins:

1. `gruff-py analyse --config <path>`
2. `.gruff-py.yaml` in the project root
3. `[tool.gruff-py]` in `pyproject.toml`
4. Built-in defaults from `RuleRegistry.defaults()`

Use `--no-config` to skip all config files.

## YAML Example

```yaml
schemaVersion: gruff-py.config.v0.1

failOn:
  analyse: advisory
  report: none
  dashboard: none

minimumPythonVersion: "3.11"

deepScanBudget:
  enabled: true
  maxLines: 20000
  maxBytes: 2000000

paths:
  ignore:
    - ".agents/"
    - ".antigravitycli/"
    - ".claude/"
    - ".codex/"
    - ".goat-flow/"
    - "tests/fixtures/**"

allowlists:
  acceptedAbbreviations:
    - API
    - URL

selection:
  excludeRules:
    - docs.missing-module-docstring

sensitiveExclusions:
  - rule: sensitive-data.aws-access-key
    path: app/aws-sample.env
    reason: Synthetic key used by the loader fixture; not a live credential.

rules:
  size.file-length:
    threshold: 900
    severity: error

  test-quality.excessive-mocking:
    thresholds:
      maxMocks: 4

  naming.short-variable:
    options:
      acceptedShortNames:
        - i
        - j
        - k
```

## pyproject.toml Example

```toml
[tool.gruff-py]
schemaVersion = "gruff-py.config.v0.1"
minimumPythonVersion = "3.11"

[tool.gruff-py.deepScanBudget]
enabled = true
maxLines = 20000
maxBytes = 2000000

[tool.gruff-py.failOn]
analyse = "advisory"
report = "none"
dashboard = "none"

[tool.gruff-py.paths]
ignore = [
    ".agents/",
    ".antigravitycli/",
    ".claude/",
    ".codex/",
    ".goat-flow/",
    "tests/fixtures/**",
]

[tool.gruff-py.allowlists]
acceptedAbbreviations = ["API", "URL"]

[tool.gruff-py.selection]
excludeRules = ["docs.missing-module-docstring"]

[[tool.gruff-py.sensitiveExclusions]]
rule = "sensitive-data.aws-access-key"
path = "app/aws-sample.env"
reason = "Synthetic key used by the loader fixture; not a live credential."

[tool.gruff-py.rules."size.file-length"]
threshold = 900
severity = "error"

[tool.gruff-py.rules."test-quality.excessive-mocking"]
thresholds = { maxMocks = 4 }

[tool.gruff-py.rules."naming.short-variable".options]
acceptedShortNames = ["i", "j", "k"]
```

## Supported Keys

Top-level keys:

| Key | Type | Meaning |
|---|---|---|
| `schemaVersion` | string | Config schema literal; must equal `gruff-py.config.v0.1` |
| `failOn` | table | Per-command `--fail-on` defaults (see [Severity Gate](#severity-gate)) |
| `minimumSeverity` | string | Display floor: lowest severity the report shows, and the project default for `--min-severity` (see [Severity Gate](#severity-gate)) |
| `minimumPythonVersion` | string | Minimum Python version, currently at least `3.11` |
| `deepScanBudget` | table | Paired line/byte limits for deep Python analysis; either exceeded bound degrades the file |
| `paths` | table | Path ignore configuration |
| `allowlists` | table | Naming and dead-code allowlists |
| `selection` | table | Rule and pillar selection |
| `sensitiveExclusions` | list of tables | Reviewed scopes where one sensitive-data rule stays quiet (see [Sensitive Data Exclusions](#sensitive-data-exclusions)) |
| `rules` | table | Per-rule settings |
| `outputVolumeHintThreshold` | integer | Finding count at which `analyse --format text` appends a pointer to `summary --group-by=rule` (default `50`; `0` disables) |

`failOn`:

| Key | Type | Meaning |
|---|---|---|
| `analyse` | string | Default `--fail-on` for `gruff-py analyse` (one of `advisory`, `warning`, `error`, `none`) |
| `report` | string | Default `--fail-on` for `gruff-py report` |
| `dashboard` | string | Default `--fail-on` seeded into the dashboard form |

`deepScanBudget`:

| Key | Type | Meaning |
|---|---|---|
| `enabled` | boolean | Enables the budget (default `true`); set false to disable it |
| `maxLines` | positive integer | Maximum physical source lines before degradation (default `20000`) |
| `maxBytes` | positive integer | Maximum source bytes before degradation (default `2000000`) |

The budget applies only after `.py` source classification. Exceeding either
bound keeps the file analysed and continues raw-text size, sensitive-data, and
configuration checks, but omits masking, suppression-directive parsing, AST
walking, and other deep Python analysis. A non-fatal `bounded-deep-scan`
diagnostic names the path, both measured counts, both effective limits, and
whether they came from `default`, `config`, or `cli`. Use
`--deep-scan-budget LINES:BYTES` on `analyse`, `report`, `summary`, `dashboard`,
or `hook` to atomically override both limits; `--deep-scan-budget off` disables
the guard. The CLI value wins over config.

`paths`:

| Key | Type | Meaning |
|---|---|---|
| `ignore` | list of strings | Project-relative ignore patterns |

`allowlists`:

| Key | Type | Meaning |
|---|---|---|
| `acceptedAbbreviations` | list of strings | Complete abbreviation list accepted by naming rules; a configured list replaces, rather than extends, the family seed |
| `deadCode` | table | Dead-code allowlist with `symbols`, `decorators`, and `paths` keys (each a list of strings) that suppress dead-code findings |

The 0.5 key `allowlists.secretPreviews` is removed: sensitive-data previews are always redacted, so the key no longer allowed anything. A configuration carrying it, even as an empty list, is refused with an error that says why; `gruff-py migrate-config` deletes it.

`selection`:

| Key | Type | Meaning |
|---|---|---|
| `tiers` | list of strings | Include selected rule tiers |
| `pillars` | list of strings | Include selected pillars |
| `rules` | list of strings | Include selected rule ids |
| `excludePillars` | list of strings | Exclude selected pillars |
| `excludeRules` | list of strings | Exclude selected rule ids |

Per-rule settings:

| Key | Type | Meaning |
|---|---|---|
| `enabled` | bool | Enable or disable the rule |
| `threshold` | number | Single numeric threshold for rules with warning/error metric defaults |
| `severity` | string | Finding severity for `threshold`: `warning` or `error` |
| `thresholds` | table | Named numeric threshold knobs, such as `maxAssertions` or `maxMocks` |
| `options` | table | Rule-specific options |

Use `threshold` plus `severity` for metric rules that have warning/error
defaults. Keep `thresholds` for named tuning values. Do not combine
`threshold` and `thresholds` in the same rule entry.

Unknown top-level keys and structural configuration errors are rejected and
exit `2`: the default text output prints an error to stderr, while
`--format json` emits a `config-error` diagnostic object.
Unknown rule IDs and per-rule keys follow the warning policy in
[Unknown Rule And Option Keys](#unknown-rule-and-option-keys-warn-by-default---strict-config-to-fail).

## Sensitive Data Exclusions

Use `sensitiveExclusions` to record individual findings a reviewer has accepted. Entries match by
rule and path so a credential value never becomes part of the configuration.

A built-in test-path skip also hides security and sensitive-data findings in test, fixture, and example files, counting each skip in `suppressions`. It covers every shipping security and sensitive-data rule. A configured `sensitiveExclusions` entry runs first, so any finding it claims is counted under that entry. Recognised third-party comments (`# nosec`, zizmor ignores) can also suppress findings and add their own audit rows.

```yaml
sensitiveExclusions:
  - rule: sensitive-data.aws-access-key
    path: app/aws-sample.env
    reason: Synthetic key used by the loader fixture; not a live credential.
```

```toml
[[tool.gruff-py.sensitiveExclusions]]
rule = "sensitive-data.aws-access-key"
path = "app/aws-sample.env"
reason = "Synthetic key used by the loader fixture; not a live credential."
```

You write every entry by hand. No preview, message excerpt, or matched value is ever turned into
an entry automatically, and no `analyse` flag generates this section.

| Key | Type | Meaning |
|---|---|---|
| `rule` | string | Exactly one rule id, inside the sensitive-data pillar |
| `path` | string | Exactly one project-relative path, as findings report it |
| `symbol` | string | Optional qualified symbol that narrows the scope further |
| `reason` | string | Non-empty rationale a reviewer can judge |

A finding is suppressed only when its rule id, its project-relative path, and - when the entry
names one - its symbol all match exactly. The same rule in another file and another rule in the
same file both keep reporting. No sensitive-data rule stamps a symbol today, so an entry carrying
`symbol` correctly matches nothing.

An entry that matches nothing is not an error. It reports `suppressed: 0`, so removing the
underlying secret never breaks a build.

Every one of these is a fatal configuration error naming the entry index and the key to fix:

- `rule` missing, empty, or carrying a wildcard, glob, or regular-expression metacharacter;
- `rule` naming a pillar or tier selector rather than one exact rule id;
- `rule` naming an unknown rule id, or a known rule id outside the sensitive-data pillar;
- `path` missing, empty, absolute, containing `..`, or carrying a glob metacharacter;
- any key outside `rule`, `path`, `symbol`, and `reason` - `message_contains`, `value`, and
  `preview` included;
- `reason` missing, empty, or whitespace-only;
- a second entry with the same `rule`, `path`, and `symbol`, because two entries claiming one
  scope would split the audit count.

A finding covered by a sensitive exclusion is removed before scoring and exit-code checks. Every
entry publishes one row in the report's `suppressions` array.

```json
{"index": 0, "rule": "sensitive-data.aws-access-key", "paths": ["app/aws-sample.env"],
 "reason": "Synthetic key used by the loader fixture; not a live credential.", "suppressed": 2}
```

`symbol` appears only on an entry that scopes itself to one, so a row without it omits the key
rather than publishing `null`. That is the `gruff.analysis.v3` and `gruff.summary.v3` row; the hook
payload publishes a different shape, described in
[Output Formats → Hook JSON](output-formats.md#hook-json).

`analyse --format text` and `summary` print the same total under a `Sensitive exclusions` heading;
`summary --format json` carries the same `suppressions` array with the same per-entry
`suppressed` count, because it is the analysis document with only the top-level `findings` array
removed. No reported
field carries matched value material: `reason` and `path` come from your configuration, and nothing
in the audit row is derived from the value a rule matched.

## Accepted Abbreviation Vocabulary

`naming.abbreviation` treats tokens such as `ctx`, `cfg`, `req`, and `idx` as
unclear until the project documents them. When one of those tokens has one
established domain meaning, add it to `allowlists.acceptedAbbreviations` rather
than suppressing each finding.

The configured list replaces the universal seed; it does not extend it. Start
from the visible list produced by `gruff-py init`, retain the seed entries the
project uses, and append reviewed project vocabulary. Configuring only `ctx`
would also remove seed entries such as `id`, `url`, and `db` from the resolved
allowlist.

In gruff-py the list is subtracted from `naming.abbreviation`'s curated
blocklist (`attr`, `cfg`, `ctx`, `defn`, `func`, `idx`, `lst`, `mgr`, `msg`,
`params`, `pkg`, `pwd`, `req`, `res`, `tmp`, `tok`, `usr`, `var`), and no other
rule reads it. None of the sixteen seeded words is on that blocklist, so the
seed changes no gruff-py finding today. It is there so one configuration file
carries the same vocabulary to every Gruff port; the other four apply it
through their own naming rules. An entry changes gruff-py's results only when
it names a blocklisted token.

Prefer a rename when the short token is temporary, ambiguous, or means
different things in different modules. The allowlist is a project vocabulary
contract, not a general exemption for short names.

## Retired Rule Options (`0.6.0`)

`naming.boolean-prefix` (including `acceptedBooleanNames`) and `security.unsanitized-markdown-interpolation` (including `labelSanitizers` and `urlSanitizers`) were retired in 0.6.0. Delete their settings, selections, and inline `# gruff: disable=` comments — selections naming a retired ID exit `2`, while inline suppressions warn (`suppression-unknown-rule`, since `0.7.0`) and obsolete `rules:` blocks warn by default or fail under `--strict-config`.

## Tooling And Evaluation Paths

gruff-py does not currently support path-scoped rule or severity overlays in a
single config. `paths.ignore` is not a structural-noise control: it removes the
matched files from every rule, including security and sensitive-data checks.

For a tooling or evaluation tree that needs a lower structural bar, use
explicit config files and separate runs. Explicit filenames such as
`.gruff-py-tooling.yaml` are loaded only when passed with `--config`, so they do
not change the normal project scan.

For example, a reviewed guidance-only tooling config can relax selected
structural rules:

```yaml
schemaVersion: gruff-py.config.v0.1
rules:
  complexity.cognitive:
    threshold: 30
    severity: warning
```

A separate safety config keeps the same tooling path gated without running the
structural catalogue:

```yaml
schemaVersion: gruff-py.config.v0.1
selection:
  pillars:
    - security
    - sensitive-data
```

Run production, tooling guidance, and tooling safety as distinct checks:

```bash
gruff-py analyse src/ --config .gruff-py.yaml
gruff-py analyse tools/ --config .gruff-py-tooling.yaml --fail-on none
gruff-py analyse tools/ --config .gruff-py-tooling-security.yaml --fail-on advisory
```

The guidance run still renders structural findings without failing, while the
safety run gates every finding from the selected safety pillars. Calibrate the
tooling config against your real scripts rather than copying the example
threshold verbatim. For inline suppressions on active rules, keep the rationale
local and suppress only the named rule; see
[Suppressing Findings](rules.md#suppressing-findings).

## Severity Gate

`failOn` sets per-command defaults for the `--fail-on` flag. The resolved
threshold is the first match of:

1. `--fail-on <value>` passed on the command line.
2. `failOn.<command>` from the loaded config.
3. The built-in default for that subcommand (`analyse: advisory`; `report` and
   `dashboard`: `none`).

The accepted values are `advisory`, `warning`, `error`, and `none` — no
aliases. The off-switch value is `none`. Use `none` to publish reports
without failing the run.

Keys must be the gateable subcommand names (`analyse`, `report`, `dashboard`).
Any other key, such as `summary: advisory`, is a hard error rather than being
silently ignored.

Across the Gruff family only `analyse` and `report` are accepted by every port, so a
polyglot repository that shares one `failOn` block should write only those two keys.
`dashboard` is accepted by gruff-go, gruff-php and gruff-py, and `summary` by gruff-go
and gruff-ts; each other port refuses the key with exit 2 rather than ignoring it,
because it ships no gate for that command.

`minimumSeverity` is a different key: one severity (`advisory`, `warning`, or
`error` - not `none`) that sets the project default for the `--min-severity`
display filter, so it changes which findings are printed and never the exit
code. Like the flag, the configured floor is recorded in JSON output: the
`displayFilter` block reports how many findings it hid, and `summary.findings`
keeps the full-run counts. A per-command map under `minimumSeverity` is
refused, and the error names `failOn`.

[ADR-019](../.goat-flow/learning-loop/decisions/ADR-019-per-command-minimum-severity.md)
records the earlier per-command `minimumSeverity` design, now superseded, and
the alternatives it rejected.

## Schema Version

`schemaVersion: gruff-py.config.v0.1` is required at the top of every
`.gruff-py.yaml` and `[tool.gruff-py]` block. Configs without it (including
pre-0.1.2 files) are rejected on load. For legacy YAML, preview and apply the
supported migration with:

```bash
gruff-py migrate-config --dry-run
gruff-py migrate-config --output gruff-py.migrated.yaml
```

For `[tool.gruff-py]` in `pyproject.toml`, update `schemaVersion` by hand;
`migrate-config` does not rewrite TOML. `init --force` is not a schema-recovery
or source-conversion command: it accepts only a valid `.gruff-py.yaml` target.

## Unknown Rule And Option Keys: Warn By Default, `--strict-config` To Fail

Unknown rule-level config keys downgrade to warnings instead of aborting the
run: an unknown rule id, an unknown key inside a rule section, an unknown
`thresholds.<name>` knob (including the legacy two-tier `warning`/`error`
shape), a `threshold` on a rule without a severity rubric, or a `severity`
without a `threshold`. An unknown `options.<name>` key follows the same path.
The accepted option names come only from that rule's registered defaults; a
rule with no default options accepts no configured option names.

For example, this misspells `allow_bullets` while also setting the valid
`min_fields` sibling:

```yaml
rules:
  docs.dataclass-attributes:
    options:
      min_fields: 6
      allowBullet: false
```

A normal scan warns with the exact dotted key
`rules.docs.dataclass-attributes.options.allowBullet`, removes only that key,
applies `min_fields`, and keeps the registered `allow_bullets` default. The
warning is echoed to stderr, rendered in the text report's `Config warnings`
block, and serialized in the additive `run.configWarnings` JSON array. Config
warnings never change the finding-driven exit code.

Pass `--strict-config` (on `analyse`, `report`, and `summary`) to turn those
shapes into hard failures. The same example then stops at the full dotted key
and lists the registered alternatives without claiming the typo was ignored.
This is useful for CI jobs that must not run with a half-applied config.
Structural errors - non-table sections, wrong value types, unknown top-level
keys, and `schemaVersion` mismatches - always fail regardless of the flag.

The loader has no generic option type schema. Once an option name is registered,
its consuming rule owns value validation — for example, falling back to its
built-in defaults or raising a configuration error when an option has the wrong
type or shape.

## Migrating Legacy Configs: `gruff-py migrate-config`

`gruff-py migrate-config` rewrites known legacy key shapes in the discovered
YAML config (`.gruff-py.yaml` or `.gruff.yaml`; `--config <path>` selects an
explicit file):

- `rules.<id>.thresholds: {warning, error}` becomes a single `threshold` plus
  `severity`. When both tiers are present the error tier wins (the warning
  tier is dropped, honouring the single-threshold contract); a warning-only
  tier maps to `severity: warning`.
- A missing or stale `schemaVersion` is pinned to the current value.
- A per-command `minimumSeverity` map is renamed to `failOn`, the key
  that gates the exit code; a bare `minimumSeverity` severity is the display
  floor and keeps its name.
- `paths.ignore`, `allowlists`, `selection`, per-rule `enabled` and `options`,
  and valid `thresholds` knobs pass through unchanged.

The command prints one line per change plus a unified diff. Pass `--output <path>` to write the migrated file to a new destination (the original file is never modified in place), or `--dry-run` to preview without writing. YAML comments are not preserved when a rewrite happens - review the diff before committing. `pyproject.toml` `[tool.gruff-py]` blocks are not rewritten; the command prints the equivalent hand-edit instructions instead.

## Ignored Paths

Source discovery applies five layers of exclusions, in order:

1. **Configured `paths.ignore` patterns.** Project-relative globs are
   authoritative for directory walks, explicit file operands, and changed-region
   scans.
2. **VCS internals.** `.git`, `.hg`, and `.svn` are always blocked, including
   with `--include-ignored` or an explicit file operand.
3. **`.gitignore` exclusions.** Directory scans honour `.gitignore` files
   from the Git worktree root down to each file's parent. A nested
   `pyproject.toml` changes the reporting root but keeps those exclusions.
   Outside Git, a scan of a nested project also reads the ignore files between
   the launch directory and that project. A deeper `.gitignore` can re-include
   a file with `!keep.py` unless a parent directory is itself excluded.
   `.git/info/exclude` and the user's global gitignore are not consulted.
4. **Third-party copies, build output and minified files.** Directories named
   `vendor`, `vendors`, `third_party`, `third-party` or `bower_components`
   (reason `dependency`) or `dist` (reason `build-output`), compared in any
   letter case at any depth, and files with `.min.` directly before the final
   extension, such as `settings.min.json` (reason `generated`), are skipped
   even when a `.gitignore` exists.
5. **No-gitignore fallback.** When no `.gitignore` exists along the chain
   described in step 3, gruff-py skips `.fleet`, `.idea`, `.vscode`,
   `build`, `coverage`, and `node_modules`, plus Python's
   `.mypy_cache`, `.pyre`, `.pytest_cache`, `.pytype`, `.ruff_cache`, `.tox`,
   `.venv`, `__pycache__`, `htmlcov`, and `venv` exceptions, at any depth.

`--include-ignored` bypasses layers 3 to 5 only. An explicit supported file
also bypasses those three layers. Lockfile names do not exclude a file: eligible
forms such as `package-lock.json` are scanned, while `.lock` files remain outside
the existing extension set.

A Python file whose opening comments or docstring say that a tool generated it,
such as `# Generated by the protocol buffer compiler`, is still scanned. It gets
no documentation, naming or `waste.empty-function` findings, because the next run
of the generator would undo the fix. A header does not count if it credits an AI
assistant or says that somebody edited the file by hand.

## Baselines

Baselines are for incremental adoption on existing projects. After reviewing
the current findings, generate a baseline:

```bash
gruff-py analyse . --generate-baseline
```

This writes `gruff-baseline.json` at the project root using `gruff.baseline.v4`.
If that file holds a v3 baseline from `0.8.0`, the command refuses to replace it.
[Save the new file separately](../UPGRADING.md#upgrade-a-python-v3-baseline).
The text receipt counts accepted occurrences and shows the findings that
couldn't be saved. Only those findings can trigger the exit gate.
Use `--generate-baseline reviewed.json` or `--generate-baseline=PATH`
to choose a path relative to the current directory.

A failed scan preserves the existing file. If a refresh would drop unchecked
reviews, repeat the original scan or use `--force` to discard those reviews.
This includes reviews that a temporary configuration would hide by raising a threshold.

Future `analyse` and `report` runs apply that
default baseline automatically, suppressing findings whose line-free identity
still matches within the count the row accepts. Use `--baseline <path>` on
`analyse` or `report` for an explicit baseline (`--baseline-path <path>` remains
accepted as a deprecated alias), or `--no-baseline` to audit without any
baseline. A `gruff-py.baseline.v1` or `gruff.baseline.v1` file fails closed with
exit `2` and names
`gruff-py analyse --migrate-baseline <old> --generate-baseline=<new path>`,
which carries the reviews forward and preserves the original.

Generate and apply baselines with the same paths, config, and ignore flags you
plan to use in CI; the baseline only records findings from the files scanned in
that run. `--generate-baseline` exits with code `2` with `--diff`, `--diff-base`,
`--since` or `--changed-ranges`, because it would drop every review outside the
changed code.

## Display Filters Are Not Config Selection

Two groups of CLI options look alike and are not. `--exclude-rule`,
`--include-rule`, `--exclude-pillar`, and `--include-pillar` are
execution-level: the excluded rules do not run, so the score and the exit code
move with them. They are the one-run form of config `selection`, and a baseline
generated under them records only the rules that ran.

`--include-rule` runs the rules you name even if they are off by default, or this
config turns them off, excludes them or selects other rules. Their thresholds,
severity and options still come from this config. `--exclude-rule` and
`--exclude-pillar` on the same command still win. `--include-pillar` runs only the
pillar's rules that this config allows.

Display filters — `--min-severity`, `--hide-rule`, `--show-rule`,
`--hide-pillar`, and `--show-pillar` — filter what gets rendered. They do not
change scoring or the `--fail-on` exit calculation.

Use config `selection` when you want to change which rules run for every run
rather than one.
