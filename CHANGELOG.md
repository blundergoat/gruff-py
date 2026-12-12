# Changelog

All notable changes to `gruff-py`. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning is [SemVer](https://semver.org) with the pre-1.0 caveat: while the project is on `0.MINOR.PATCH`, a minor bump (`0.1.x → 0.2.0`) is permitted to break. Every breaking change carries a `BREAKING:` marker and a migration path regardless of which component moves; the only thing pre-1.0 relaxes is the version-number signal.

## v0.7.0 - 2026-12-12

### Added

- **Three new security rules, on by default** - `security.timing-safe-comparison` reports an HMAC, or a hash beside a secret-looking name such as `signature` or `password`, compared with `==` or `!=` instead of `hmac.compare_digest()`. `security.jwt-verify-bypass` reports a PyJWT or python-jose decode that lists the `none` algorithm, and one that skips signature verification when the same function verifies no token and uses the claims beyond logging. `security.plaintext-transport-literal` reports an `http://` URL naming a remote host that reaches `requests`, `httpx`, `aiohttp` or `urllib.request`. Flask, SQLAlchemy and Django report none of them. Set `rules.<id>.enabled: false` to turn one off.
- The hook accepts staged changes, unstaged changes, and patches piped to `--diff -`. New-only gating needs a Git comparison or baseline.

### Changed

- `security.shell-injection` now reports dynamic shell commands in default scans. The built-in test-path skip still applies.
- `security.weak-crypto` now reports in default scans; on Flask, SQLAlchemy and Django it adds 1 finding, in Django. The built-in test-path skip still applies.
- **`security.unsafe-pickle` reports only request data** - A pickle-family load reports when web request data reaches it in the same function, including the raw request body, cookies, uploaded files and base64-decoded request text, such as `pickle.loads(base64.b64decode(request.COOKIES["token"]))`. Loads of caches, files on disk, database rows and function arguments no longer report, and baseline entries for them go stale.
- **`security.unsafe-yaml-load` is on by default, and explicit unsafe loaders report only request data** - `yaml.load` without a Loader still always reports. `yaml.unsafe_load`, and `yaml.load` with a loader not proven safe, report when web request data, including the raw body or an uploaded file, reaches the stream in the same function, such as `yaml.load(request.FILES["file"], yaml.Loader)`. Explicit unsafe loads of repository files, caches and function arguments no longer report, and baseline entries for them go stale. On Flask, SQLAlchemy and Django the rule adds no finding.
- `security.ssrf` and `security.path-traversal` treat request cookies, uploaded files and the raw request body as user input, and follow request text through `base64.b64decode`, `base64.standard_b64decode` and `base64.urlsafe_b64decode`, including when a `base64` import renames them.
- `security.silent-except` now reports unexplained, pass-only broad exception handlers in default scans. Findings are advisory, and the built-in test-path skip still applies.
- **`security.hardcoded-framework-secret-key`, `security.insecure-temp-file`, `security.unsafe-pickle`, `security.xxe` and `sensitive-data.private-key` are on by default** - They report without a config change, and a baseline generated while they were off does not cover their findings. On Flask, SQLAlchemy and Django they add 1 finding, from `security.xxe` in Django. Set `rules.<id>.enabled: false` to turn one off; a `sensitive-data.private-key` finding cannot be baselined, so record a reviewed one under `sensitiveExclusions:` with a reason.
- **13 security rules now give OWASP Top 10:2025 categories** - Rule documentation, `list-rules`, SARIF and finding metadata carry the 2025 value, such as `A05:2025-Injection` for `security.jinja2-autoescape-off`. Eight rules whose CWEs sit in more than one 2025 category, or in none, keep their 2021 value. Update any filter or dashboard keyed on the old values.
- Constructor parameters can be documented on the class, on `__init__`, or across both. On the same 100 Flask files, `docs.missing-function-docstring` rose from 553 to 577 findings (+24). The parameter rules now read grouped NumPy names, typed Sphinx fields and escaped variadic names. Dataclass fields can use adjacent string literals, and a `functools.cached_property` summary can describe its value. These corrections left the other Flask rule counts unchanged.
- The generated fix guidance for 77 rules now directs readers to address the finding. Rule-specific guidance is retained.

- **BREAKING: unknown or retired rule IDs in `# gruff:` suppression comments now warn instead of exiting `2`** - They give a `suppression-unknown-rule` warning and the run continues, which reverses 0.6.0; a retired ID's message says to remove it from the comment. To keep blocking on them, run `hook --fail-on-diagnostics`, which exits `1` on the warning.

- **BREAKING: Scans use the project root wherever you run them, so reviewed findings keep their baseline matches** - `analyse`, `report`, `summary`, `hook` and `check-ignore` read that root's config. Running `analyse sample.py` from `src` now reports `src/sample.py`. There was no deprecation window because the same file previously had a different baseline path from each launch directory.
  - `analyse` and `report` look for `gruff-baseline.json` in that root. Pass `--baseline PATH` to apply a file in `hook`. `summary` counts findings before baseline filtering, and `check-ignore` only reads config.
  - The root is the nearest directory at or above the scanned files, or above the directory you run in when you name none, that holds `pyproject.toml`, `.git`, `.gruff-py.yaml` or `.gruff.yaml`. A directory tree with none of these files keeps the previous root.
  - A package with its own `pyproject.toml` is its own root, even when scanned from the repository root: there, `analyse packages/a` reports `src/sample.py` instead of `packages/a/src/sample.py`.
  - A baseline generated with 0.6.0 from a subdirectory, or from the repository root for such a package, may contain paths that now come back as new findings. Review those findings, then run `analyse --generate-baseline` from the project root to replace the baseline. Paths given to `--config` and `--baseline` still resolve from the launch directory.

- `size.function-length` counts code lines, including continuations in calls and literals. The Flask scan reported zero findings before and after at the default limit. Existing baseline entries still match their declarations. Review new findings before refreshing a baseline with `gruff-py analyse . --generate-baseline gruff-baseline.json`.

- `docs.missing-return-doc` is on by default. It checks documented callables, including those returning `None`, and tests that still lack a docstring. On 100 Flask files it reported 556 findings, up from zero with the previous default. Of those, 371 were on tests without a docstring. Set `rules.docs.missing-return-doc.enabled: false` to restore the previous default. With the rule enabled, `options.everyCallable: false` checks only documented public callables annotated to return a value.

- `docs.ignore-directive-reason` reports a `# ty: ignore` comment that gives no reason, whether it names one rule, several or none. The comment is reported at the end of a line of code and on a line of its own, including the form at the top of a file that covers the whole file. An ignore comment that directly follows another on the same line no longer counts as its reason, so `# type: ignore[assignment]  # ty: ignore[invalid-assignment]` is reported once until a reason is added. On FastAPI's 1,181 Python files the rule reported 296 findings, up from 230 (+66): 50 name a ty comment and 16 name the `# type: ignore` beside one. To clear a finding, add a reason on the same line after ` - `, ` -- ` or a second `#`; `rules.docs.ignore-directive-reason.enabled: false` turns the whole rule off.

- **`analyse` is faster on large Python projects** - In median timings of five runs on one machine, SQLAlchemy (682 files) took 12.0 s instead of 62.0 s and Django (3,032 files) 16.1 s instead of 72.0 s, with identical findings and output.
  - On Linux, a scan of more than one file runs the per-file rules in up to eight worker processes, never more than the available CPUs. Peak memory, counting every worker, rose to 1.9 times the previous figure on SQLAlchemy and 1.5 times on Django. macOS, Windows, one-file scans and the `dashboard` server keep a single process.

### Fixed

- `security.weak-crypto` uses password-specific names for its SHA-256 and SHA-512 password-storage check.
- `security.weak-crypto` recognizes passphrase arguments to MD5 and SHA-1, including passphrases used to derive encryption keys.
- `security.weak-crypto` skips hashes inside a key-extension loop when the initial MD5 digest already meets its fixed local length. The initial hash and extensions for larger or variable lengths still report.
- `security.weak-crypto` no longer reports MD5 or SHA-1 over fresh `os.urandom` or `secrets.token_*` bytes, such as an HTTP Digest client nonce. A hash that also takes a password still reports.
- `security.unsafe-yaml-load` accepts an explicit fallback between PyYAML's Python and C safe loaders when the loader binding is fixed. This includes a local optional importer that returns PyYAML on success and raises on failure.
- `security.timing-safe-comparison` skips plain text fingerprints read from session state with a literal `text_hash` key when the key and compared values carry no other secret names.
- Python source containing a NUL byte exits 2 with a `parse-error` diagnostic even when the file exceeds the structural scan budget.
- `dead-code.unused-private-attribute` counts reads through any receiver in the same file, including reads of the previous value in augmented assignments.
- With a baseline or Git base, `hook` no longer reports file- or project-level findings in files outside the selected changes.
- `hook --diff <ref>` now reads base files whose names Git quotes, such as non-ASCII names, when it compares findings with the base.
- Config errors explain how to migrate legacy YAML or edit TOML and how to keep active selections when removing retired rule IDs.
- **Text piped to `--diff -` that is not a patch now fails the run** - An upstream command that failed and printed an error instead of a diff used to exit `0` with nothing checked. `analyse` now exits `2` with a `changed-region` diagnostic. An empty patch and a rename-only patch are still accepted.
- **A staged scan refuses a file that also has unstaged edits** - `--diff=staged` matched the staged line numbers against the file on disk, so after you edited other lines of a staged file without staging them, a finding on the staged lines could move out of range and the check came back clean. It now exits `2` with one `changed-region` diagnostic naming the file, as gruff-go does; stage or stash the other edits, or use `--diff=working-tree`. An unstaged edit in a file you did not stage still blocks nothing.
- **A patch piped to `--diff -` no longer reports unchanged code near your edit** - Only lines the patch adds now count as changed, so an ordinary `git diff` with three context lines gives the same findings as `git diff --unified=0`; before, an untouched function just above a one-line change could be reported.
  - An added line that starts with `++` no longer hides changes further down the same file. Git prints that line as `+++`, which gruff-py read as the start of another file, so `--diff`, `--since` and piped patches could miss the changes below it.
- **Python files that start with a byte-order mark now analyse** - Files saved with the mark, as some Windows editors do, used to fail with `invalid non-printable character U+FEFF` and exit `2`; text files also lose the mark before text checks read them.
- **A deeply nested Python file no longer crashes the scan** - A file whose syntax tree nests more than 320 levels deep, such as a 600-term expression, now gets a `parse-error` diagnostic and keeps its text checks, so the run exits `2` with a report instead of a `RecursionError` traceback; some deeper trees that analysed before, such as a 400-term `+` chain, now get this diagnostic too.
- **Five rules no longer crash on deeply nested expressions** - An assertion message, return annotation or class base nested about 190 brackets deep, or a comment or quoted annotation holding a long run of `-`, used to end the scan with a `RecursionError` or `MemoryError` traceback in `test-quality.static-analysis-redundant-test`, `docs.missing-return-doc`, `naming.generic-function`, `security.silent-except` or `dead-code.exported-but-unreferenced`; those rules now treat the expression as one they cannot read.

### Removed

- **BREAKING** Retired five opt-in rules after the precision review. Remove `security.dangerous-function-call`, `security.django-raw-sql`, `security.github-actions-secrets-in-pr`, `security.header-injection` and `security.variable-import` from rule settings, selections and inline suppressions.

## v0.6.0 - 2026-11-29

`0.6.0` is a coordinated family release: all five gruff ports now share the same machine-readable contracts, and the catalogue drops from 130 rules across 12 pillars to 94 rules across 10 pillars (67 on by default, 27 opt-in, 36 removed). `UPGRADING.md` has the migration commands and the retreat path to `0.5.x`.

### Breaking changes

- **BREAKING: machine JSON moves to `gruff.analysis.v3` and `gruff.summary.v3`** - Ignored and missing paths move under `paths`, the composite to `score.composite.{score,grade}`, changed-region counts to `summary.suppressedFindings` and `diff.filteredFindings`, and Python-only run metadata under `run.extensions.py.run`. `summary --format json` is the analysis document without top-level `findings`. There is no v2 compatibility writer.
- **BREAKING: agent-hook output moves from `gruff.hook.v1` to `gruff.hook.v2`** - The envelope adds required `run` and `suppressions` keys, and `hook` now exits `1` when an explicit `--fail-on`, `--fail-on-new`, or `--fail-on-diagnostics` gate trips and `2` when the run cannot complete; `0.5.x` exited `0` whenever analysis ran.
- **BREAKING: `list-rules --format json` publishes thresholds under `thresholds`** - Scalar `threshold` becomes a named map such as `{"maxLines": 100}`, and rules without a threshold omit the key; `.gruff-py.yaml` and SARIF rule properties are unchanged.
- **BREAKING: the per-command exit gate moves from `minimumSeverity:` to `failOn:`** - A per-command `minimumSeverity:` map now exits `2`; scalar `minimumSeverity` stays as a display floor that never changes scores or exit codes. Rename the key with `gruff-py migrate-config --output gruff-py.migrated.yaml` (`--dry-run` to preview).
- **BREAKING: baselines move to `gruff.baseline.v3`, and finding identities change once** - Identities no longer include line numbers, so edits above a finding stop expiring its review, and same-named functions no longer share reviews; collisions report a `baseline-collision` diagnostic. `v1` baselines fail closed; `gruff-py analyse --migrate-baseline <old> --generate-baseline=<new>` carries reviews forward and leaves the original untouched. Overwriting a non-v3 `gruff-baseline.json` needs `--force`.
- **BREAKING: sensitive-data findings cannot be baselined and default to `warning`** - Silence reviewed matches with reason-bearing `sensitiveExclusions:` entries instead. `aws-access-key`, `database-url-password`, `gcp-service-account-key`, `phi-pattern`, `private-key`, and `url-credentials` drop from `error`, so set `severity: error` on any of them that `--fail-on error` must still block.
- **BREAKING: SARIF `partialFingerprints.gruffFingerprint` uses the line-free identity** - Existing code-scanning alerts close and reopen once on upgrade, then survive line shifts; sensitive-data findings carry no `partialFingerprints`.
- **BREAKING: scoring moves to the normalized family curve with a fixed 12-pillar divisor** - Duplicating a project no longer changes its grade, the composite always averages all 12 pillars so fixing a finding never lowers it, `score.pillars[].penalty` and `score.topOffenders[]` use raw weight, `score.evaluatedFiles` and `score.scoredPillars` are new, and runs that evaluate nothing publish a `null` composite (`Composite: n/a (nothing evaluated)`). Measured precision changes six confidence ratings: `complexity.cognitive` and `waste.empty-function` high to medium, `naming.identifier-quality` high to low, `docs.dataclass-attributes` and `docs.missing-module-docstring` medium to high, and `naming.short-variable` low to high. Recalibrate score thresholds tuned against `0.5.x`.
- **BREAKING: empty or unreadable `--changed-ranges` exits `2`** - `analyse` and `hook` report one `changed-region` diagnostic instead of falling back to a whole-tree scan; skip the run when your computed range is empty.
- **BREAKING: file discovery follows the family fallback policy** - Scans defer to `.gitignore`, and `vendor`, `vendors`, `third_party`, `third-party`, `bower_components`, and `dist` directories (any case or depth) plus `*.min.*` files are skipped even under `.gitignore`; pass `--include-ignored` or name the file to scan them. Explicit file operands bypass Git and fallback exclusions, and lockfiles are no longer skipped by name.
- **BREAKING: nine size and complexity rules report in two bands** - A value over the limit but under `1.5x` reports as `advisory` (`limitBand: lower`); at `1.5x` or above it keeps the configured severity (`limitBand: upper`). `--fail-on warning` and `--fail-on error` stop failing on lower-band findings, default `analyse` still fails on `advisory`, and crossing a band keeps the finding's identity. Affected: `size.file-length`, `size.class-length`, `size.function-length`, `size.parameter-count`, `size.attribute-count`, `size.public-method-count`, `complexity.cognitive`, `complexity.cyclomatic`, and `complexity.nesting-depth`.
- **BREAKING: docstring rules cover private callables, and `docs.missing-param-doc` reports once per function** - `docs.missing-function-docstring`, `docs.missing-param-doc`, and `docs.missing-raises-doc` default to `everyCallable: true` (set `rules.<id>.options.everyCallable: false` to check public callables only), and a missing `test_*` docstring in a test file reports as `advisory`. `docs.missing-param-doc` lists every missing parameter under `metadata.parameters` (replacing `metadata.parameter`) and rejects blank descriptions.
- **BREAKING: 36 rules are removed** - Precision measured on unseen code left them below the 50% retention line (ADR-029). Their IDs now exit `2` in inline `# gruff: disable=` comments, `selection`, `sensitiveExclusions`, and the `--include-rule`, `--exclude-rule`, `--show-rule`, and `--hide-rule` flags; obsolete `rules:` blocks only warn (or fail under `--strict-config`).
  - `complexity`: `complexity.halstead-volume`, `complexity.maintainability-index`.
  - `dead-code`: `dead-code.unused-private-function`.
  - `docs`: `docs.complex-branch-rationale`, `docs.useless-docstring`.
  - `modernisation`: `modernisation.f-string-candidate`.
  - `naming`: `naming.boolean-prefix`, `naming.confusing-name`, `naming.hungarian-notation`, `naming.module-name-mismatch`.
  - `security`: `security.django-mark-safe`, `security.sql-concatenation`, `security.unsanitized-markdown-interpolation`.
  - `sensitive-data`: `sensitive-data.high-entropy-string`, `sensitive-data.pii-test-fixture`.
  - `test-quality`: `test-quality.conditional-logic`, `test-quality.eager-test`, `test-quality.exception-type-only`, `test-quality.extends-production-class`, `test-quality.loop-in-test`, `test-quality.magic-number-assertion`, `test-quality.mock-without-expectation`, `test-quality.multiple-aaa-cycles`, `test-quality.mystery-guest`, `test-quality.parametrize-annotation`, `test-quality.private-reflection`, `test-quality.skipped-without-reason`, `test-quality.sleep-in-test`, `test-quality.tautological-type-assertion`, `test-quality.trivial-snapshot`.
  - `waste`: `waste.commented-out-code`, `waste.empty-class`, `waste.one-line-function`, `waste.redundant-variable`, `waste.unused-import`, `waste.unused-parameter`.
- **BREAKING: 27 rules are now opt-in** - Their precision is unproven or below their pillar's floor, so they ship off by default; `docs/rules.md` gives each reason. Enable one with `rules.<id>.enabled: true` (`--include-rule` alone does not); existing `enabled: true` settings keep working.
  - `complexity`: `complexity.cyclomatic`.
  - `dead-code`: `dead-code.exported-but-unreferenced`.
  - `docs`: `docs.missing-return-doc` (also defaults `everyCallable: false` and recognizes result prose when enabled).
  - `naming`: `naming.generic-function` (accepts recognized Django command, docutils directive, thread, and logging handler hooks when enabled).
  - `security`: `security.dangerous-function-call`, `security.django-raw-sql`, `security.github-actions-secrets-in-pr`, `security.hardcoded-framework-secret-key`, `security.header-injection`, `security.insecure-temp-file`, `security.shell-injection`, `security.silent-except`, `security.unsafe-pickle`, `security.unsafe-yaml-load`, `security.variable-import`, `security.weak-crypto`, `security.xxe`.
  - `sensitive-data`: `sensitive-data.api-key-pattern`, `sensitive-data.database-url-password`, `sensitive-data.private-key`, `sensitive-data.url-credentials`.
  - `test-quality`: `test-quality.loop-assertion-without-message`, `test-quality.no-assertions`, `test-quality.setup-bloat`, `test-quality.sut-not-called`, `test-quality.test-function-too-long`, `test-quality.trivial-assertion`.

### Changed

- **Grouped summaries show mixed severities** - `gruff-py summary --group-by rule` prints counts such as `7 error, 11 advisory` when a rule reports at several severities; JSON output is unchanged.
- **New `sensitiveExclusions:` config section** - Each hand-written entry silences one reviewed sensitive-data match by exact rule, project-relative path, optional symbol, and required reason, never by secret value, and gets its own `suppressions` audit row.
- **Security and sensitive-data rules skip test, fixture, and example files** - That covers `test`, `tests`, `__tests__`, `spec`, `testdata`, `fixtures`, and `examples` folders and test filenames such as `test_*.py` and `*_test.py`; each skip is counted as a `source: "built-in"` row.
- **Bandit and zizmor suppressions are honoured** - Bare `# nosec` suppresses security and sensitive-data findings, and zizmor `ignore[unpinned-uses]` or `ignore[dangerous-triggers]` suppresses the matching workflow rule, on the same line or the line above (`# nosec B301` suppresses nothing); each is recorded as a `source: "inline"` row and a suppressed SARIF result.
- **Duplicate dynamic-import findings merge** - An `__import__` call matched by both `security.dangerous-function-call` and `security.variable-import` reports once, under `security.dangerous-function-call`, with a `source: "duplicate"` row and a suppressed SARIF result.
- **Large files keep their safety checks** - Python files over 20,000 lines or 2,000,000 bytes skip AST analysis but keep size, sensitive-data, and config checks and emit a `bounded-deep-scan` diagnostic; tune with `deepScanBudget` or `--deep-scan-budget LINES:BYTES|off`.
- **Length rules count code lines only** - Blank lines, comments, docstrings, and decorators no longer count toward `size.file-length`, `size.function-length`, `size.class-length`, `size.average-function-length`, `test-quality.setup-bloat`, `test-quality.test-function-too-long`, or `test-quality.test-longer-than-sut`. `size.function-length` counts a multi-line literal, wrapped call, or wrapped signature as one statement, and `size.public-method-count` counts properties and `@overload` stubs once.
- **Copied tests group into one finding by default** - `test-quality.repeated-structure-missing-parametrize` reports three or more copied tests in one container as a single finding; `groupFindings: false` restores per-test rows.
- **Fewer false positives**:
  - `naming.short-variable` exempts `TypeVar`, `ParamSpec`, and `TypeVarTuple` bindings; `waste.empty-function` exempts classes nested in tests, pluggy hookspecs, and `TYPE_CHECKING` ellipsis stubs; `docs.missing-class-docstring` exempts classes nested in test functions; and naming checks recognize singular `test/` folders.
  - `complexity.nesting-depth` counts an `elif` chain as one level; `complexity.cyclomatic` skips test files and counts `match` as one decision.
  - Secret rules ignore 20 vendor-documented sample credentials and masked `AKIA`/`ASIA` AWS keys, plus stock local DB credentials (`sensitive-data.database-url-password`), template URL userinfo (`sensitive-data.url-credentials`), empty or placeholder `.env.example` entries (`sensitive-data.hardcoded-env-value`), and marker-only PEM parser constants (`sensitive-data.private-key`).
  - `security.github-actions-secrets-in-pr` targets `pull_request_target` and skips unreachable event-guarded jobs and steps; `security.silent-except` accepts explanatory comments; `security.weak-crypto` skips no-argument `digest_size` constructors.
  - `docs.missing-function-docstring` names only the missing sections; `docs.ignore-directive-reason` skips generated files and accepts issue references; `design.runtime-sys-path-mutation` allows top-level mutation in standalone scripts; `dead-code.exported-but-unreferenced` counts references from ignored paths.
  - Test-quality rules accept named `subTest` loops, `pytest.param` ids, raising fakes, class-local assertion helpers, collected test files, plain `setup` outside test paths, and single literal response snapshots.
- **Clearer fix guidance and rule docs** - Fix guidance changes for `security.insecure-temp-file`, `security.insecure-tls-protocol`, `sensitive-data.jwt-token`, and `security.xxe`, complexity advice no longer suggests extracting helpers, and `list-rules` and `docs/rules.md` publish reviewed false-positive shapes.
- **`--generate-baseline` names its own destination** - `--generate-baseline=PATH`, or a following word ending in `.json`, picks the file; any other word stays a scan target, so `--generate-baseline src` writes `gruff-baseline.json` and scans `src`. `--generate-baseline-path` still works but warns.

### Fixed

- **`hook` matches `analyse` on duplicates and baselines** - `hook --diff` keeps newly added duplicate findings visible, and `hook --baseline` uses the identity `analyse` computes.
- **Correlated findings without a line share one penalty** - `ScoreCalculator` bills correlated size or complexity findings on one function once, even when callers pass line-less findings directly.
- **Invalid `.gitignore` patterns no longer crash scans** - A lone `!` or trailing backslash is skipped, and the file's other patterns still apply.
- **Relative paths resolve from the launch directory** - `analyse ..`, `summary ..`, `report ..`, `--baseline`, `--generate-baseline`, and `--migrate-baseline` resolve from the working directory, and an out-of-root `--config` failure emits a JSON `config-error` envelope instead of a traceback.
- **Machine output no longer leaks host paths, and `#` in a symbol no longer aborts baselines** - JSON and SARIF drop absolute `metadata.projectRoot` values and config paths, `docs.missing-readme` baseline paths normalize to `README.md`, `#`-bearing symbols are marked `baselineStatus: notEligible`, and baseline tips print the canonical flags.

### Known limitations

- **Security and sensitive-data rules skip test, fixture, and example paths by default** - A real secret or unsafe call committed there is not reported; each skip is counted in `suppressions` with `source: "built-in"`.
- **No family regression suite guards the `cryptography` scan speed-up** - Scanning `cryptography` dropped from 522 s to 15 s (measured 2026-08-12), but `0.6.0` ships without a cross-port performance regression suite.

## v0.5.0 - 2026-08-16

- **Source-text checks survive Python parse failures** - Invalid Python still runs raw-source rules; parser errors stay fatal and suppressions apply.
- **SSRF sinks now require documented HTTP-client receivers** - Package and submodule imports qualify; app-owned and unimported calls stay quiet.
- **Framework request accessors retain security taint** - Supported Flask, Django, DRF, and Starlette accessors preserve request taint.
- **Module-qualified request receivers taint again** - `flask.request.args` seeds taint when an import binds the module; `other.request` stays quiet.
- **BREAKING: Markdown-link sanitizer trust is now explicit and slot-aware** - Configure exact label and URL sanitizer targets.
- **Weak hashes honour the standard-library non-security opt-out** - Only literal `usedforsecurity=False` suppresses MD5/SHA1 warnings.
- **BREAKING: `init --force` regenerates, never overwrites** - Supported settings carry over; unsafe YAML or TOML is refused untouched.
- **A first-time `init` writes a umask-derived config mode** - Fresh generation no longer emits `0600`; regeneration preserves an existing mode.
- **Unknown per-rule options no longer reach rule execution** - Normal scans warn and drop them; strict config fails on the dotted key.
- **`--fail-on` now states its diagnostic boundary** - It gates findings only; parse errors still exit 2 with `--fail-on none`.
- **Reports rename `Scope` to `Scan context`** - Text, Markdown, and HTML add a `Scoring mode:` line; scripts matching `Scope:` need updating.
- **Cross-module private-function loads now prove liveness** - Real imports keep functions; partial scans suppress unsafe advice.
- **`global` and `nonlocal` rebinds now invalidate the import they overwrite** - Loads after the rebind in that body stop proving liveness.
- **Test and fixture heuristics reject more false positives** - Pytest aliases, package metadata, and sequential digit fixtures classify correctly.
- **PII fixture scanning follows path segments, not substrings** - `integration_tests` still qualifies; `latest` and `test-scan-repos` no longer do.
- **File length counts substantive lines** - Blank lines, comments, and PEP 257 docstrings are free; other strings count. Limits stay fixed.
- **Large source files analyse without tokenizer stalls** - Sources with no `gruff` suppression marker skip tokenization instead of stalling.
- **Scans are slower than 0.4.1** - Whole-project analysis costs time: corpus scans run 15-30% slower and `cryptography` moves from 15.5s to 17.7s.
- **Dashboard compatibility help is honest and remote binds are deliberate** - Public binds need `--allow-public`; no-op flags are disclosed.
- **Boolean naming now matches scalar annotation shapes exactly** - Scalar bools qualify; containers, callables, and mixed unions do not.
- **Boolean predicate vocabulary now follows exact identifier tokens** - Final `alive`/`contains` and standalone `has` qualify.
- **`todo` is no longer a universal placeholder identifier** - Domain names stay quiet; first-token and numbered placeholders still warn.
- **CI inputs are pinned and lock drift fails early** - Actions use verified SHAs; installs use the lock and permissions stay read-only.
- **Destructive-command hook preserves quoted cleanup targets** - Proven local paths with spaces pass; unsafe or unresolved targets fail.
- **Generated rule-catalog facts no longer drift across current docs** - Current docs derive rule and pillar totals from registered definitions.
- **Known limitation: composite scores remain volume-sensitive** - PyGoat scores 58.45 while requests, Flask, and pytest remain below 23.

## v0.4.1 - 2026-06-14

- **New `correctness.unsafe-numeric-coercion`** - Warns on `int()` after weak Unicode digit guards or unbounded float conversion.
- **New `correctness.substring-vocabulary-match`** - Warns when free-text parameters use substring membership against literal vocabularies.
- **New `security.unsanitized-markdown-interpolation`** - Warns when dynamic Markdown link labels or URLs lack a wrapping sanitizer call.
- **New `design.runtime-sys-path-mutation`** - Warns on runtime `sys.path.insert`/`append`, except tests and guarded scripts.
- **New `dead-code.exported-but-unreferenced`** - Full scans flag exports with no real loads; allowlists cover dynamic entry points.
- **Maintenance** - Rule docs moved to `catalog_docs.py`; the catalogue reached 130 rules across 12 pillars.
- **Unknown rule keys warn by default** - `--strict-config` restores hard failures; structural and schema errors always abort.
- **New `migrate-config` command** - Converts legacy YAML, preserves supported settings, previews diffs, and directs TOML users to edit.
- **Fewer module-name mismatch false positives** - Exempts helper-rich modules, value envelopes, private files, and test filenames.

## v0.4.0 - 2026-06-11

- **Corpus-verified false-positive sweep** - Removed 7, 165, and 202 findings from AI-Trader, headroom, and supervision.
- **Security rules are more precise** - SQL needs stronger evidence; constants, credential placeholders, and test PII get safer handling.
- **`extends-production-class` understands test bases** - `*TestCase` and configured `additionalTestBases` count as scaffolding.
- **Project rules report scan scope honestly** - Narrow scans add a partial-context caveat; full-root paths stay full-project.
- **Display filters disclose hidden findings** - Text shows visible and hidden counts; scoring and exit codes still use every finding.
- **Agent hooks support `--exclude-rule`** - Repeatable or comma-separated exclusions alter one run without editing project config.
- **PR review fixes improve precision** - Dynamic SQL, warning assertions, tokenizer fallbacks, constants, and protocol references classify correctly.
- **Maintenance** - Catalog relations moved to `catalog_related.py`; rule docs stamp versions; source prefilters reduce work.

## v0.3.1 - 2026-06-09

- **Agent-hook contract v1** - `gruff-py hook` emits `gruff.hook.v1`, supports baselines and changed ranges, and returns structured errors.
- **Symbol-scoped diffs suppress inherited debt** - File and class findings surface only when their anchor or header is touched.
- **BREAKING: analysis schema is now `gruff.analysis.v2`** - Replace `gruff-py.analysis.v1` in consumers; other schema IDs are unchanged.
- **New `static-analysis-redundant-test` rule** - Flags tests that only restate same-file declarations; dynamic and behavioral cases stay quiet.
- **Text and summary output reshaped** - Adds composite grades and severity totals; non-text formats, identities, and schemas stay unchanged.
- **Quality hook adds focused summaries and self-tests** - Shows capped, severity-sorted changed-line findings and fails soft without a repo root.
- **Maintenance** - Hook CLI moved to `gruffpy.cli_hook`, keeping the main CLI under its file-length limit.

## v0.3.0 - 2026-06-02

- **BREAKING: `complexity.npath` removed** - Delete it from selections and rule config; pinned configs now fail as unknown.
- **BREAKING: `design.god-method` retired** - Remove its suppressions and regenerate baselines; correlated scoring remains.
- **BREAKING: rules use one threshold and severity** - Replace warning/error maps, or rerun `gruff-py init --force`.
- **Changed-region analysis added** - `analyse` supports ranges, refs, diffs, and scopes; hooks use native filtering without baselines.
- **New `check-ignore` command** - Reports whether paths are ignored and why, using analysis semantics and git-like exit codes.
- **JSON adds `ignoredPathDetails`** - Reports each skipped path's source and pattern while retaining `ignoredPaths` and schema IDs.
- **`paths.ignore` is authoritative** - Config ignores apply to walks, explicit files, and diffs; `--include-ignored` cannot override them.
- **Supply-chain security rules added** - Checks action pins, workflow permissions, risky PR flows, URLs, VCS refs, and local dependencies.
- **Sensitive-data rules expanded** - Adds GCP keys, URL credentials, stronger provider tokens, placeholder guards, and reporter leak tests.
- **Noisy rubrics recalibrated** - Tightens naming, tests, waste, and magic numbers; reweights scoring without identity changes.

## v0.2.0 - 2026-05-28

Cross-port `minimumSeverity:` config dimension under the new `gruff-py.config.v0.1` schema, line-insensitive `stableIdentity` field on JSON findings, triage tooling (`summary --group-by=rule`, `list-rules <rule_id>` explain mode, analyse-text volume hint), `docs.missing-*` message reword, and `naming.parameter-type-name` retirement. Summary payload reshaped under the new `gruff.summary.v2` schema. Catalogue drops to 115 rules across 11 pillars. Four breaking changes drive the minor bump.

- **BREAKING: `--fail-on` now defaults to `advisory`** - Set `minimumSeverity.analyse: error` or pass `--fail-on error` for old behavior.
- **BREAKING: summary `pillars` is now a row list** - Replace `.items()` loops with row iteration under `gruff.summary.v2`.
- **BREAKING: configs require `gruff-py.config.v0.1`** - Run `gruff-py init --force` for YAML or add the schema line to TOML.
- **BREAKING: `naming.parameter-type-name` retired** - Remove it from selections and rule config; the catalogue now has 115 rules.
- **Per-project severity gates added** - `minimumSeverity` supports analyse, report, and dashboard; CLI flags still win.
- **Line-insensitive `stableIdentity` added** - JSON findings match across line shifts; fingerprints, SARIF, and schemas are unchanged.
- **Noisy-run triage added** - Summary groups by rule, list-rules explains one rule, and large text analyses link to guidance.
- **`docs.missing-*` messages reframed** - Findings say what needs documentation instead of inviting mechanical filler.
- **Loader errors are visible and format-aware** - Text uses clean stderr; JSON emits diagnostics instead of silent fallback.
- **`init` scaffolds richer config** - Adds per-rule descriptions, preserves key blocks on force, and seeds shared abbreviations.
- **Rule grouping uses worst severity** - Mixed-threshold rules appear at their highest emitted severity in grouped summaries.
- **Dashboard config paths resolve consistently** - Initial thresholds and scans use the same project-relative config path.
- **Allowlist defaults are preserved** - Unrelated user allowlists no longer clear seeded abbreviations or secret previews.

## v0.1.1 - 2026-05-24

Baselines promoted from reserved schema to wired feature. `gruff-py init` for default config scaffolding. Validated manual PyPI publish script. Catalogue still 116 rules across 11 pillars: `modernisation.f-string-candidate` added, `test-quality.testdox-readability` removed. Post-review CLI cleanups. Two breaking changes.

- **BREAKING: `test-quality.testdox-readability` removed** - Delete the rule from YAML or TOML config before upgrading.
- **BREAKING: baseline flags reject positional paths** - Use `--baseline-path` or `--generate-baseline-path`; dashboard placeholders are removed.
- **New `gruff-py init` command** - Writes default config, preserves ignored paths, avoids shadowing other config, and prompts safely.
- **Baseline workflows added** - Read, apply, and atomically generate baselines; legacy schemas work, and partial scans suppress stale warnings.
- **`modernisation.f-string-candidate` rule** - Flags literal `"...".format(...)` calls that can convert to f-strings.
- **`multiple-aaa-cycles` over-fires less** - Data unpacking and narrowing no longer advance Act/Assert state like function calls.
- **Validated PyPI publisher added** - Runs preflight, version, clean-tree, build, verify, and confirmation before PyPI or TestPyPI.
- **Docs and footguns expanded** - Adds CI/output guides, normalizes names and spelling, fixes totals, and records baseline and CLI traps.
- **Baseline I/O hardened** - Improves schema/decode errors, default-path detection, broken-config discovery, and write error handling.
- **Release gates fixed** - Fresh dist cleanup, baseline-free checks, dashboard baseline isolation, and prompt-safe structured output.

## v0.1.0 - 2026-05-23

First public release. Python static analyser modelled on the gruff family, with cross-implementation fingerprint compatibility from day one.

- **116-rule initial catalogue** - Covers size, complexity, maintenance, dead code, naming, docs, security, tests, and design.
- **Output formats** - Text, JSON, HTML, Markdown, GitHub annotations, hotspot, SARIF 2.1.0.
- **Configuration and dashboard** - Local dashboard, YAML/TOML config, and PHP-compatible 16-character baseline fingerprints.
- **Pinned schemas** - `gruff-py.analysis.v1`, `gruff-py.hotspot.v1`, `gruff-py.baseline.v1` (reserved).
- **Pre-release false-positive sweep** - 9 rules tightened against a 53-file dogfood project: 425 → 335 findings (-21%).
