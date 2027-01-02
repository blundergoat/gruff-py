# Upgrading

How to move a project between `gruff-py` release lines, what each minor bump breaks, and how to go back. Every breaking change below matches `CHANGELOG.md`.

## Refresh your config after upgrading

Save a copy of `.gruff-py.yaml` before running `gruff-py init --force`. Review the diff and the list of removed settings. The command keeps your ignored paths and settings that differ from the installed defaults. It removes matching values, including any you pinned deliberately. Add those pins back if you want to keep them across future upgrades.

Older starters can still pin a previous default. To adopt a changed default, delete the old override and run `gruff-py analyse .` to review the effect. If the rule has no other settings, delete its whole entry.

For legacy YAML, run `gruff-py migrate-config --config .gruff-py.yaml --output gruff-py.migrated.yaml` first. Review the new file before replacing the original. To roll back, restore the original file and the version of Gruff that read it.

`init --force` refuses a config that still names a rule the new version no longer ships, and leaves the file unchanged. Delete those IDs first; each release's section below lists them, and `migrate-config` does not remove them. If you configure Gruff in `pyproject.toml`, edit your Gruff table there by hand. For legacy YAML or a config the new version rejects, follow the migration steps below first.

## What is stable inside a release line

- Rule identifiers keep their meaning and are never renamed or repurposed within a `0.x` patch series.
- Configuration filenames, documented keys, and severity-gate exit codes stay stable across patch releases.
- Machine-output schema versions change only on a minor release (`0.5.x` → `0.6.0`).

## What changes in `0.9.0`

Your config from `0.8.0` still loads.

- **BREAKING: new baselines use `gruff.baseline.v4`.** Version 0.9.0 still reads your Python `gruff.baseline.v3` file, but it refuses to replace that file, even with `--force`. A gate such as `--fail-on-new` can fail on the first scan if a review has to be checked again. [Save the new file separately](#upgrade-a-python-v3-baseline). A few code-scanning alerts can also close and reopen once.
- **BREAKING: `summary` now uses your project baseline, so its totals and grade can change.** It exits with code `2` if the baseline has an old format or comes from another tool. Pass `--no-baseline` for the previous view.
- **BREAKING: `analyse --generate-baseline` exits with code `2` if a narrower scan would drop reviews that it did not check.** Repeat the original scan, or pass `--force` to drop them.
- `test-quality.trivial-assertion` now runs by default. A config that `init` wrote in `0.8.0` still turns it off. To run it, delete that entry from `.gruff-py.yaml`.
- Some findings in your baseline can come back as new. The [changelog](CHANGELOG.md) says which. Review them, then save the baseline again.

Upgrade with `uv add --dev 'gruff-py>=0.9,<0.10'`.

### Upgrade a Python v3 baseline

Gruff numbers functions that share a name, so that a review of one never covers another. A warning on a variable or attribute with the same name used to take one of those numbers. When you fixed that warning, a reviewed function could come back as new, or its review could cover the wrong function. Version 0.9.0 numbers functions first.

A v3 file does not say which numbers these took. If they may have moved the numbers of functions with their name, Gruff shows every review of that name as new and reports `baseline-review-required`. It never counts those reviews as resolved. All other reviews still apply.

1. Run `gruff-py analyse .` and review any findings that come back.
2. Save to a new file. This accepts every current finding, so fix the ones you do not accept first.

   ```bash
   gruff-py analyse . --generate-baseline=gruff-baseline.v4.json
   ```

3. Make the new file the default. Keep the old one, because 0.8.0 cannot read v4.

   ```bash
   mv gruff-baseline.json gruff-baseline.v3.json
   mv gruff-baseline.v4.json gruff-baseline.json
   ```

To roll back, reinstall 0.8.0 and move the v3 file back to its old name.

## What changes in `0.8.0`

**BREAKING:** Python renames `security.error-suppression` to `security.wide-exception-suppression`.
JSON reports, hook findings, SARIF results and new baselines use the new `ruleId`. PHP keeps `security.error-suppression`.

The old ID still works in CLI options, YAML, `pyproject.toml` and `# gruff:` comments.
Gruff recognises existing `gruff.baseline.v3` reviews under the old ID. You can keep your baseline unchanged.

**BREAKING:** A scan now exits with code `2` if the path of a file it would check starts with a drive prefix such as `C:` or, on Linux or macOS, contains a literal backslash.
Rename the file or add its full project path to `paths.ignore`.

**BREAKING:** `analyse --diff`, `analyse --since` and `hook --diff staged` now report every finding in a file that you move or rename without editing, so a gate that used to pass can now fail.
If you use a baseline, regenerate it after the move to accept the old findings.

**BREAKING:** `analyse --generate-baseline` now exits with code `2` with `--diff`, `--diff-base`, `--since` or `--changed-ranges`, because it would drop every review outside the changed code.
Save the baseline from a run without those options.

`--diff -` now exits with code `2` for a patch from `git diff -R`, because its line numbers may not match your files. Pipe the patch without `-R`, or swap the two revisions. Gruff cannot recognise a reversed patch made with `--no-prefix`.

It also exits with code `2` if the patch names an added or deleted file without its content, as `git diff -D` does for deletions. Pipe the patch without `-D`.

## Upgrade workflow (`0.7.x` → `0.8.0`)

1. Update CI filters and dashboards that compare Python findings by `ruleId`.
   Accept both IDs while you read reports from both versions. Once all Python reports come from `0.8.0`, match `security.wide-exception-suppression`.
2. Upgrade the package and check that the old ID resolves to the new one. If your project pins PyYAML, allow version 6.0.5 or later first.

   ```bash
   uv add --dev 'gruff-py>=0.8,<0.9'
   uv run gruff-py list-rules security.error-suppression --format json
   ```

   The returned `id` must be `security.wide-exception-suppression`.

## What changes in `0.7.0`

1. **Five security rules are removed.** The retired IDs are `security.dangerous-function-call`, `security.django-raw-sql`, `security.github-actions-secrets-in-pr`, `security.header-injection` and `security.variable-import`. A config written by `gruff-py init` in `0.6.0` names all five under `rules:`. On `0.7.0` those blocks warn and are ignored, but `init --force` and `--strict-config` refuse the file. A `selection` list, a `sensitiveExclusions` entry, or an `--include-rule`, `--exclude-rule`, `--show-rule` or `--hide-rule` flag that names one exits `2`. `migrate-config` leaves them in place, so delete them by hand.
2. **Unknown or retired rule IDs in `# gruff:` comments warn instead of exiting `2`.** The run continues with a `suppression-unknown-rule` warning, which reverses `0.6.0`. To keep blocking on them, run `hook --fail-on-diagnostics`, which exits `1` on the warning.
3. **Scans use the project root wherever you run them.** `analyse`, `report`, `summary`, `hook` and `check-ignore` read the config of the nearest directory at or above the scanned files that holds `pyproject.toml`, `.git`, `.gruff-py.yaml` or `.gruff.yaml`, and report paths from it. Running `analyse sample.py` from `src` now reports `src/sample.py`, and a package with its own `pyproject.toml` is its own root. A baseline generated with `0.6.0` from a subdirectory may report reviewed findings as new; regenerate it from the project root after reviewing them. A bare `--generate-baseline` writes `gruff-baseline.json` to that root. Paths given to `--config`, `--baseline` and `--generate-baseline` still resolve from the launch directory.

## Upgrade workflow (`0.6.x` → `0.7.0`)

1. Upgrade the package:

   ```bash
   uv add --dev 'gruff-py>=0.7,<0.8'
   ```

2. Delete the five removed rule IDs from your config: their blocks under `rules:`, and any `selection` or `sensitiveExclusions` entries, in `.gruff-py.yaml` or your Gruff tables in `pyproject.toml`. Delete them from inline `# gruff:` comments too; those only warn, but the warning stays until the ID is gone.
3. For `.gruff-py.yaml`, save a copy and run `gruff-py init --force` from the project root, then review the config diff. The refresh adds the rules new in `0.7.0`, such as `security.timing-safe-comparison`. It keeps every setting already in the file, so a config written by `init` in `0.6.0` still has `enabled: false` for the ten rules that `0.7.0` turns on: `docs.missing-return-doc`, `security.hardcoded-framework-secret-key`, `security.insecure-temp-file`, `security.shell-injection`, `security.silent-except`, `security.unsafe-pickle`, `security.unsafe-yaml-load`, `security.weak-crypto`, `security.xxe` and `sensitive-data.private-key`. Set `enabled: true` on each one you want. For the `0.7.0` default of `docs.missing-return-doc`, also set its `everyCallable` option to `true`.
4. Run `gruff-py analyse .` from the project root and review the findings. Several security and documentation rules now report by default, so a scan can report new findings in unchanged code. `CHANGELOG.md` lists each default change.
5. Once the findings are reviewed, refresh the baseline from the project root:

   ```bash
   gruff-py analyse . --generate-baseline=gruff-baseline.json
   ```

## What changes in `0.6.0`

`0.6.0` is a coordinated family release: the same breaking changes land across all five gruff ports at once so polyglot repositories upgrade once instead of port by port.

1. **Machine JSON moves to `gruff.analysis.v3` and `gruff.summary.v3`.** There is no v2 compatibility writer. Update v2 consumers to read skipped and missing paths under `paths`, the composite from `score.composite.{score,grade}`, changed-region counts from `summary.suppressedFindings` and `diff.filteredFindings`, and Python-only run data from `run.extensions.py.run`. `summary --format json` is now the analysis document with only top-level `findings` removed.
2. **The agent-hook contract moves from `gruff.hook.v1` to `gruff.hook.v2`.** The payload adds two required top-level keys: `run` (mode, scope, operands, `analysedFiles`, applied baseline) and `suppressions` (one row per configured sensitive exclusion plus built-in, inline, and duplicate audit rows). Exit codes are ratified as `0` (clean or below gate), `1` (finding or diagnostic matched `--fail-on`, `--fail-on-new`, or `--fail-on-diagnostics`), and `2` (run could not complete). Update consumers that validate the exact payload key set.
3. **`list-rules --format json` publishes thresholds as a `thresholds` map.** Single-threshold rules move from scalar `threshold` to a named map (such as `{"maxLines": 100}` or `{"threshold": 10}`); rules with no threshold omit the key. `list-rules <rule_id> --format json` changes the same way. `.gruff-py.yaml` keys and SARIF properties are unchanged.
4. **The per-command exit gate moves from `minimumSeverity:` to `failOn:`.** A `0.5` config carrying a per-command `minimumSeverity:` map exits `2` and names `failOn` (`analyse`, `report`, `dashboard` in YAML or `[tool.gruff-py.failOn]`). `minimumSeverity` survives only as a scalar display floor (`advisory`, `warning`, or `error`, not `none`) that sets `--min-severity` without affecting scores or exit codes. Run `gruff-py migrate-config --output gruff-py.migrated.yaml` (or `--dry-run` to preview) to rename the key without modifying the original file.
5. **Baselines move to `gruff.baseline.v3`, and finding identities change once.** Baseline rows now store a line-free SHA-256 identity (language, rule id, project-relative path, and symbol plus declaration ordinal — or digit-normalized message when no symbol exists) and a count, so edits above a finding no longer expire reviews. Old `v1` baselines fail closed; carry reviews forward with `gruff-py analyse --migrate-baseline gruff-baseline.json --generate-baseline=gruff-baseline.v3.json`, which leaves the original file untouched.
6. **Sensitive-data findings cannot be baselined and now default to `warning`.** Generated baselines count secrets under `sensitive.counts` with no row or path, and hand-written baseline rows cannot hide them; silence intentional fixtures with reason-bearing `sensitiveExclusions:` entries instead. All `sensitive-data.*` rules now default to `warning` (six previously defaulted to `error`), so `--fail-on error` no longer fails on them unless you set `severity: error` per rule.
7. **SARIF `partialFingerprints.gruffFingerprint` uses the durable identity, and secrets emit none.** Existing code-scanning alerts close and reopen once on upgrade, then survive ordinary edits. Sensitive-data findings publish no `partialFingerprints` so secrets are never given durable names in external tooling.
8. **Scores move to the normalized family curve with a fixed 12-pillar divisor.** Pillar scores use `floor + (100 - floor) / (1 + density / densityScale)` over `score.evaluatedFiles` (duplicating a project no longer lowers its grade), the composite averages all 12 pillars so fixing a finding never reduces the score, `score.pillars[].penalty` publishes raw weight (no 4x/5x multiplier), ties round half away from zero, and empty or unparsed runs publish `null` grades (`Composite: n/a (nothing evaluated)`). Six rules also update confidence from measured precision (`complexity.cognitive`, `docs.dataclass-attributes`, `docs.missing-module-docstring`, `naming.identifier-quality`, `naming.short-variable`, `waste.empty-function`). Recalibrate any score thresholds tuned against `0.5.x`.
9. **Empty or unreadable `--changed-ranges` exits `2` instead of scanning everything.** `--changed-ranges=` now exits `2` with one `changed-region` diagnostic and no findings on both `analyse` and `hook`. Callers that compute a range that can legitimately be empty should skip the run instead of passing an empty flag.
10. **Default file discovery follows the family fallback policy, and security/sensitive-data rules skip test paths.** Non-VCS scans defer to `.gitignore`, explicit supported files bypass Git and fallback exclusions, and `vendor`/`vendors`/`third_party`/`third-party`/`bower_components`/`dist` directories plus `*.min.*` files are skipped by default. Every shipping security and sensitive-data rule also skips test, fixture, and example paths (`test`, `tests`, `__tests__`, `spec`, `testdata`, `fixtures`, `examples`, `test_*.py`, `*_test.py`, etc.) and counts each skip as a `source: "built-in"` audit row. Real credentials or unsafe calls committed under those paths are no longer reported.
11. **Nine size and complexity rules report in two bands.** Values over the limit and under `1.5x` report as `advisory` (`limitBand: lower`); values at `1.5x` or above keep their configured severity (`limitBand: upper`). Both bands phrase breaches as `"above the limit of <N>"` so crossing bands keeps the same identity. `--fail-on warning` and `--fail-on error` stop failing on lower-band findings; default `analyse` still fails on `advisory`. Length rules also count code lines only (blank lines, comments, docstrings, and decorators are free).
12. **Documentation defaults widen to private callables, and `docs.missing-param-doc` reports once per function.** `docs.missing-function-docstring`, `docs.missing-param-doc`, and `docs.missing-raises-doc` default `everyCallable: true`. Under `docs.missing-function-docstring`, `test_*` functions in recognized test files report at `advisory` severity while production and helper callables stay at `warning`. `docs.missing-param-doc` lists every missing parameter in one finding under `metadata.parameters` (replacing `metadata.parameter`). Set `rules.<id>.options.everyCallable: false` to limit a rule to public callables.
13. **36 rules are removed (ADR-029).** Delete these IDs from inline `# gruff: disable=` comments, `selection`, `sensitiveExclusions`, and the `--include-rule`, `--exclude-rule`, `--show-rule`, and `--hide-rule` flags, all of which now exit `2`. Obsolete `rules:` blocks warn by default (or fail under `--strict-config`).
    - `complexity`: `complexity.halstead-volume`, `complexity.maintainability-index`.
    - `dead-code`: `dead-code.unused-private-function`.
    - `docs`: `docs.complex-branch-rationale`, `docs.useless-docstring`.
    - `modernisation`: `modernisation.f-string-candidate`.
    - `naming`: `naming.boolean-prefix`, `naming.confusing-name`, `naming.hungarian-notation`, `naming.module-name-mismatch`.
    - `security`: `security.django-mark-safe`, `security.sql-concatenation`, `security.unsanitized-markdown-interpolation`.
    - `sensitive-data`: `sensitive-data.high-entropy-string`, `sensitive-data.pii-test-fixture`.
    - `test-quality`: `test-quality.conditional-logic`, `test-quality.eager-test`, `test-quality.exception-type-only`, `test-quality.extends-production-class`, `test-quality.loop-in-test`, `test-quality.magic-number-assertion`, `test-quality.mock-without-expectation`, `test-quality.multiple-aaa-cycles`, `test-quality.mystery-guest`, `test-quality.parametrize-annotation`, `test-quality.private-reflection`, `test-quality.skipped-without-reason`, `test-quality.sleep-in-test`, `test-quality.tautological-type-assertion`, `test-quality.trivial-snapshot`.
    - `waste`: `waste.commented-out-code`, `waste.empty-class`, `waste.one-line-function`, `waste.redundant-variable`, `waste.unused-import`, `waste.unused-parameter`.
14. **27 rules are now opt-in.** Enable any retained rule explicitly with `rules.<id>.enabled: true` (before `0.10.0`, `--include-rule` alone does not turn an opt-in rule on; existing explicit `enabled: true` settings stay active). See [docs/rules.md](docs/rules.md) for per-rule reasons.
    - `complexity`: `complexity.cyclomatic`.
    - `dead-code`: `dead-code.exported-but-unreferenced`.
    - `docs`: `docs.missing-return-doc`.
    - `naming`: `naming.generic-function`.
    - `security`: `security.dangerous-function-call`, `security.django-raw-sql`, `security.github-actions-secrets-in-pr`, `security.hardcoded-framework-secret-key`, `security.header-injection`, `security.insecure-temp-file`, `security.shell-injection`, `security.silent-except`, `security.unsafe-pickle`, `security.unsafe-yaml-load`, `security.variable-import`, `security.weak-crypto`, `security.xxe`.
    - `sensitive-data`: `sensitive-data.api-key-pattern`, `sensitive-data.database-url-password`, `sensitive-data.private-key`, `sensitive-data.url-credentials`.
    - `test-quality`: `test-quality.loop-assertion-without-message`, `test-quality.no-assertions`, `test-quality.setup-bloat`, `test-quality.sut-not-called`, `test-quality.test-function-too-long`, `test-quality.trivial-assertion`.

## Upgrade workflow (`0.5.x` → `0.6.0`)

1. Review the list above to see which breaks affect your repository. Projects without a committed baseline or custom config mainly see the rule, scoring, and docstring default changes.
2. Upgrade the package:

   ```bash
   uv add --dev 'gruff-py>=0.6,<0.7'
   ```

3. Migrate your configuration: run `gruff-py migrate-config --output gruff-py.migrated.yaml` (or `--dry-run` to preview) to rename `minimumSeverity:` to `failOn:`, or `gruff-py init --force` to rewrite a valid `.gruff-py.yaml` while preserving supported settings. Delete inline `# gruff: disable=` comments that name retired rules (such as `security.unsanitized-markdown-interpolation`), because `migrate-config` edits config files only and retired inline suppressions exit `2`.
4. Carry a baseline forward rather than regenerating it so reviewed findings stay reviewed:

   ```bash
   gruff-py analyse --migrate-baseline gruff-baseline.json --generate-baseline=gruff-baseline.v3.json
   ```

   Use `--generate-baseline=PATH` for an explicit destination. Migration leaves the original `0.5.x` baseline untouched so you can inspect the diff before replacing your default file.
5. Run `gruff-py summary . --group-by rule` and verify rule counts, scores, and any `sensitiveExclusions:` entries before re-enabling CI gates.

## Limitations

- Baselines generated before `0.6.0` cannot be loaded directly. Migrate them rather than hand-editing them.
- Sensitive-data findings are not baselineable in `0.6.0`. Replace baselined secrets with reason-bearing `sensitiveExclusions:` entries.
- Finding identities change once at this release. Previously reviewed findings appear as new until baseline migration runs.

## Retreat

To return from `0.8.0` to `0.7.x`, pin the previous release line and restore your pre-upgrade config and baseline.

```bash
uv add --dev 'gruff-py>=0.7,<0.8'
```

From `0.7.0`, pin `'gruff-py>=0.6,<0.7'`. From `0.6.0`, pin `'gruff-py>=0.5,<0.6'`.
After a retreat to `0.5.x`, `--migrate-baseline` remains available whenever you return.

## Reporting an upgrade regression

Open an issue at <https://github.com/blundergoat/gruff-py/issues> with the version you moved from, the version you moved to, the command you ran, and the finding that changed. A finding that moved without a documented break above is a regression rather than an upgrade cost.
