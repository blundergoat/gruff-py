# Changelog

All notable changes to `gruff-py`, in [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format. Versions follow [SemVer](https://semver.org), except that a `0.x` minor release may break things. Every break is marked `BREAKING:` with a migration path.

## v0.9.0 - 2026-12-27

### Added

- Enable `test-quality.discarded-check` to find equality and identity comparisons whose results the test ignores, including comparisons inside `unittest.mock.patch`.

### Changed

- `init` now writes a smaller config that inherits rule defaults on upgrade. `init --force` keeps local ignores and overrides that differ from current defaults, and lists each setting it removes.
- Text reports show scan status and reviewed counts. Security findings come first, and selected documentation rules show at most ten examples each. Use `analyse --format json` for the complete list.
- **BREAKING: Python baselines now use `gruff.baseline.v4`.** Fixing a warning on a variable could bring back a reviewed function with the same name, or move its review to another function. Version 0.9.0 numbers functions first. It still reads v3, shows a review again if a variable could have changed its number, and never replaces the v3 file, even with `--force`. In four projects, 10 of 14,184 reviews came back. [Save the new file separately](UPGRADING.md#upgrade-a-python-v3-baseline).
- `summary` now uses the project baseline. Totals and grades can change, and its JSON includes the applied baseline. Old baselines and files from another tool cause exit 2. Pass `--no-baseline` for the previous view or `--baseline PATH` to select a file.
- `analyse --generate-baseline` refuses to overwrite a baseline if a narrower scan would discard unchecked reviews. Repeat the original scan or pass `--force` to discard them.
- A successful baseline save exits `0` when it accepts all findings. Only unsaved findings can trip the exit gate.
- `security.xxe` reports the standard library's XML parsers only in files that turn on `feature_external_ges`. Without it, those parsers ignore external entities.
  The rule still reports lxml calls, unless you pass a parser created with `resolve_entities=False`.
- `dead-code.unused-private-attribute` counts reads in every scanned file, names written as strings, and names that an f-string builds for `getattr`.
  It also accepts assignments to a property, or to a class attribute built by a call, because these run code.
  Hooks and other scans of selected files now check only `__name` attributes, because they cannot see every read.
  Its message now says that no scanned Python file reads the attribute, and its advice is to check compiled or other unscanned code before you remove it.
- The text report suggests `gruff-py summary`. It used to suggest `uv run gruff-py summary`, which needs `uv`.
- Documentation, naming and empty-function findings no longer appear in a file whose header says that a tool generated it.
  Every other rule still checks that file. A header does not count if it credits an AI assistant or says that somebody edited the file by hand.
- `waste.empty-function` accepts a method that a scanned subclass implements, and a body with a comment that says why it is empty.
  It also accepts a docstring that says the function does nothing or exists to be overridden, and names such as `noop` or `NullHandler`.
  A comment or docstring that says work remains, such as `# Implement this method`, does not count as a reason.
  In test files it reports only empty tests. Hooks and other scans of selected files now skip other empty methods, because they cannot see every subclass.
- `security.silent-except` also reports a broad handler that only continues the loop. A comment inside the handler or on its `except` line can explain it.
- `waste.unreachable-code` also finds code after an `if`, `try`, `match` or endless loop that never lets the code below it run.
- `test-quality.trivial-assertion` now runs by default. It reports an assertion that always passes or always fails, such as `assert True`.
  This can add findings, so update your baseline if you use one. To turn the rule off, set `enabled: false` for it in `.gruff-py.yaml`.
  A config that `init` wrote in `0.8.0` already does that. To run the rule there, delete its entry.
- `test-quality.trivial-assertion` also reads unittest calls such as `self.assertTrue(True)`, and `assert (value, "message")`.
  It accepts an `assert False` that a test uses only to raise an exception for its handler.
  It accepts `assert False` where the test must not get to, unless a broad handler hides the failure.
- `size.attribute-count` leaves out class constants written in capitals, and `size.parameter-count` skips `@overload` declarations.
- A test without a docstring now gets one documentation finding instead of two, unless it has parameters or raises an exception.
- A blank docstring on a function or method now counts as a missing one.
- `naming.identifier-quality` skips test files.
- `docs.ignore-directive-reason` accepts `# noqa: E501` without a reason, and a reason in the comment directly above the line.
- `docs.todo-density` reports a file only when it has at least three markers.
- If you use a baseline, some accepted findings can come back as new. Most are `docs.ignore-directive-reason` where a line has `noqa: E501` and a second ignore,
  or `security.weak-crypto` for passwords, whose message changed. Review them, then run `analyse --generate-baseline`.
- `hook --diff -` now reports whole-file findings, such as `size.file-length`, for files that the patch adds, renames or copies, so `--fail-on` can stop on them. For files that the patch only edits, they stay hidden.

### Fixed

- The refusal for another Gruff tool's baseline now names that tool and suggests a separate filename, whichever baseline format the file uses. It used to suggest a migration that could not work. `analyse --generate-baseline` now needs `--force` to replace such a file at any path, not only `gruff-baseline.json`.
- `analyse --diff` and `hook` now check edited lines even when a Git text converter hides them from the displayed patch.
- `analyse` and `hook` no longer skip a file with merge conflicts or stop with an unrelated error. `--diff unstaged` checks the whole file, and `--diff staged` exits `2` and names the file.
- `hook --report-size-crossings` now compares functions that share a name in the order they appear, and only if both versions have the same number of them.
- `docs.missing-return-doc` no longer checks constructors and destructors, and accepts more ways to describe a result, such as `Return: text`.
  It gives its own advice for functions that never return and for methods left to subclasses.
- `docs.missing-function-docstring` also asks for the result, so writing the docstring no longer leads to a second finding. It skips stubs under `TYPE_CHECKING`.
- `docs.missing-param-doc` and `docs.stale-param-doc` read bulleted entries, names with an escape or a default value, and several names in one entry.
  `docs.missing-param-doc` also reads `Annotated[..., Doc("...")]`, and so does `docs.missing-function-docstring` for constructors.
- A docstring line that starts with a Sphinx role, such as ``:class:`Plugin` ``, no longer hides the `Args:` section below it.
- `docs.missing-raises-doc` accepts a sentence that names every raised exception, and skips methods that only raise `NotImplementedError`.
- `docs.missing-class-docstring` skips nested `Meta` classes and Django migrations.
- `docs.dataclass-attributes` accepts comments beside the fields, `:param` entries, typed `:ivar` entries and prose that names the fields.
  It no longer counts class attributes without a type as fields.
- `naming.short-variable` and `naming.identifier-quality` report a name once per function, class or module.
- `naming.short-variable` and `naming.abbreviation` skip `testing/` folders and `test_*.py` or `*_test.py` files in any folder.
- `naming.identifier-quality` accepts names such as `temp_directory`, `x509` and `x1`, and `bar` unless the file also uses `foo`, `baz` or `qux`.
- `naming.short-variable` accepts `r, g, b` unpacked together, and type variables however `typing` was imported.
- `size.public-method-count` and `size.attribute-count` skip test classes that extend a project's own base class.
- `design.runtime-sys-path-mutation` accepts a Sphinx `conf.py`, a `noxfile.py` and test files in any folder.
- Rules that skip protocols and enums now recognise `Protocol[T]`, `IntFlag` and Django's `TextChoices` and `IntegerChoices` too.
  They no longer skip classes that extend `asyncio.Protocol`.
- `test-quality.mock-only-test` no longer mistakes an HTTP call such as `client.patch(...)` for a mock.
- `test-quality.naming-consistency` ignores classes that hold no tests.
- Test-quality rules no longer check `conftest.py`, because pytest never collects a test there.
- `waste.unreachable-code` accepts a `yield` after a `raise` when it is what makes the function a generator.
- `security.silent-except` no longer mistakes a library class such as `pytest.fail.Exception` for `Exception`.
- Most security rules find the same call under any import name, such as `from subprocess import run` or `import hashlib as h`.
  `security.ssrf`, `security.xxe`, `security.jinja2-autoescape-off` and `security.hardcoded-framework-secret-key` still miss some renamed imports or imports inside a function.
- `security.shell-injection` accepts commands built only from fixed text or from values quoted with `shlex`, unless such a value stands inside other quotes.
- `security.path-traversal` and `security.ssrf` follow request data through joined paths and fallback values.
  They accept a value that the code checked first, for example with `isalnum()` or against a fixed list. For a whole host name, only known values count.
- `security.disabled-ssl-verification` also finds `verify = False` on a requests session, `ssl=False` in aiohttp and unchecked `ssl` contexts.
  Its message for `urllib3.disable_warnings()` now says that the call hides warnings, not that certificate checks are off. Save a baseline again if it holds that finding.
- `sensitive-data.private-key` also reports OpenPGP private keys.
- `security.hardcoded-framework-secret-key` also finds a Flask `secret_key` and a Django key set through a constant.
- `security.cors-wildcard-with-credentials` also checks Starlette and FastAPI middleware.
- `security.paramiko-no-host-key-check` also finds a policy passed as a class, such as `paramiko.AutoAddPolicy` without brackets.
- `security.insecure-tls-protocol` also finds `minimum_version` set to an old version, and ignores constants that are only compared or translated.
- `security.insecure-random` and `security.weak-crypto` no longer read `author` as `auth`.
- `security.unsafe-pickle` also covers `cloudpickle`, `joblib.load` and `pandas.read_pickle`.
- `security.github-actions-remote-shell` also finds `bash <(curl ...)` and a download that continues on the next line.
- `security.github-actions-pull-request-target` no longer reports a checkout that the workflow's own conditions make unreachable.
- `security.github-actions-unpinned-action` no longer reports actions of the project's own GitHub owner. It reads the owner from `[project.urls]` in `pyproject.toml`.
- `sensitive-data.private-key` no longer reports a block that is empty or holds only a mask, such as `...` or `****`, or a placeholder such as `<your key here>`.
- A docstring with thousands of spaces after `:param`, or a file with thousands of empty functions, no longer stalls a scan.
- A `.gitignore` line with a reversed range, such as `[z-a]`, no longer stops the scan. Gruff skips that line and applies the others.
- A file with thousands of private-key headers and no closing marker no longer makes gruff-py hang.
- A `.gruff-py.yaml`, `.gruff.yaml` or `pyproject.toml` that is a pipe or a link to a device no longer makes gruff-py hang or run out of memory.
  Scans treat such a file as missing, and `init --force` leaves it unchanged.

## v0.8.0 - 2026-12-24

### Added

- `hook --report-size-crossings` reports oversized functions that reach the upper size band. It includes untracked files and exits with code `2` if a branch and a tag share the requested name.
- `analyse` and `report` accept `--profile security` to run and score only security and sensitive-data rules.
  `--profile default` preserves the configured selection.
- JSON analysis reports list the files counted in `paths.analysedFiles` under `paths.extensions.py.paths.scanned`.

### Changed

- BREAKING: Python reports now use `security.wide-exception-suppression` in place of `security.error-suppression`. PHP keeps the old ID.
  [Update filters that read Python reports](UPGRADING.md). Existing CLI options, configs, suppressions and baselines still accept the old ID.
- BREAKING: A scan now exits with code `2` if the path of a file it would check starts with a drive prefix such as `C:` or, on POSIX, contains a literal backslash.
  Rename the file or add its full project path to `paths.ignore`, because reports cannot identify it reliably. Diff scans check only the changed files.
- `hook --diff <ref>` and `hook --diff working-tree` now check only files that differ from the base, so a syntax error in an unrelated file no longer fails the hook.
  Untracked files that Git ignores are no longer checked, even if you name them, and rules that need the whole project, such as
  `design.single-implementor-protocol`, no longer run in these comparisons.
- BREAKING: `analyse --diff`, `analyse --since` and `hook --diff staged` now report every finding in a file that you move or rename without editing, as `hook --diff <ref>` already did.
  A gate that used to pass can now fail. If you use a baseline, regenerate it after the move to accept the old findings.
- BREAKING: `analyse --generate-baseline` now exits with code `2` with `--diff`, `--diff-base`, `--since` or `--changed-ranges` and leaves the file unchanged.
  It used to replace the whole baseline with only the findings in the changed code. Save from a run without those options.
- `docs.stale-param-doc` now reports medium confidence. A hook set to require high confidence no longer blocks on these warnings.
- `gruff-py init` no longer adds `.github/` to `paths.ignore`, so new projects scan GitHub Actions workflows.
  `init --force` preserves existing `paths.ignore` entries.
- `gruff-py` now requires PyYAML 6.0.5 or later. If your project pins an older version, update that pin before upgrading.

### Fixed

- `docs.stale-param-doc` accepts options passed through `**kwargs` and ordinary parameters named `cls` or `self` on module functions.
- Test functions and classes can share a file without a naming warning. Mixed function styles now produce just one finding, including in files named `*_test.py`.
- Documentation checks no longer ask for a Raises section when a local handler catches the exception.
- Scans limited to selected rules or pillars leave baseline findings for unchecked rules unresolved.
- `docs.todo-density` counts markers in Python comments and ignores strings and identifiers.
- JSON reports no longer crash when an ignored file has a name such as `a:b.py`. `metric-calibration` exits with code `2` and a message if it would have to read one.
- `analyse --diff`, `analyse --since`, `hook --diff staged` and `hook --diff unstaged` now check changed files that you name through a symlink.
  They used to skip them without a message.
- `analyse --diff -` and `hook --diff -` resolve Git diffs from subdirectories with either `--relative` or `--no-relative` (ties favor the repository root), scan pure rename destinations whole-file, accept `git format-patch` preambles, and reject invalid octal modes, out-of-section metadata, and malformed binary blocks.
- `analyse --diff -` and `hook --diff -` now exit with code `2` for a reversed Git patch (`git diff -R`). Its line numbers may not match your files. Pipe the patch without `-R`, or swap the two revisions.
- `analyse --diff -` and `hook --diff -` now exit with code `2` if the patch names an added or deleted file without its content, as `git diff -D` does for deletions. Pipe the patch without `-D`. Empty files still pass.
- `hook --report-size-crossings` now rejects `^!`, `^@`, and `^-` range shorthands as `usage-error` and fails closed when `bounded-deep-scan` skips structural analysis.

## v0.7.0 - 2026-12-12

### Added

- Three security rules, on by default:
  - `security.timing-safe-comparison` reports secrets compared with `==` instead of `hmac.compare_digest()`.
  - `security.jwt-verify-bypass` reports JWT decodes that skip signature checks.
  - `security.plaintext-transport-literal` reports `http://` URLs to remote hosts in HTTP clients.
- `hook` accepts staged changes, unstaged changes and patches piped to `--diff -`.

### Changed

- **BREAKING:** Unknown or retired rule IDs in `# gruff:` comments now warn (`suppression-unknown-rule`) instead of exiting `2`; run `hook --fail-on-diagnostics` to keep blocking on them.
- **BREAKING:** Scans use the project root wherever you run them, so `analyse sample.py` from `src` reports `src/sample.py`. The root is the nearest directory at or above the scanned files holding `pyproject.toml`, `.git`, `.gruff-py.yaml` or `.gruff.yaml`.
  - Commands read that root's config, `analyse` and `report` read its `gruff-baseline.json`, and a bare `--generate-baseline` writes it there; paths given to `--config`, `--baseline` and `--generate-baseline` still resolve from where you run.
  - Nested directory scans and hook comparisons still honour `.gitignore` files up to the Git worktree root.
  - Review findings that a subdirectory baseline now reports as new, then run `analyse --generate-baseline` from the project root.
  - There was no deprecation window because the old baseline paths changed with the launch directory.
- These rules now run by default, so a baseline made while they were off won't cover their findings: `security.shell-injection`, `security.weak-crypto`, `security.silent-except` (advisory), `security.unsafe-yaml-load`, `security.unsafe-pickle`, `security.hardcoded-framework-secret-key`, `security.insecure-temp-file`, `security.xxe`, `sensitive-data.private-key` and `docs.missing-return-doc`.
  - Turn one off with `rules.<id>.enabled: false`.
  - `docs.missing-return-doc` checks documented callables, including those returning `None`, and tests that still lack a docstring; set `options.everyCallable: false` to check only public callables annotated to return a value.
  - A config written by `gruff-py init` in `0.6.0` keeps these rules off, even after `init --force`; `UPGRADING.md` lists the lines to change.
  - `sensitive-data.private-key` findings can't be baselined; record reviewed ones under `sensitiveExclusions:`.
- `security.unsafe-pickle`, and `security.unsafe-yaml-load` with an explicit unsafe loader, report only loads of web request data in the same function, so baseline entries for other loads go stale.
- `security.ssrf` and `security.path-traversal` treat cookies, uploaded files and what `.read()` returns from them, the raw body and base64-decoded request text as user input.
- 13 security rules report OWASP Top 10:2025 categories, while eight others keep 2021; update filters keyed on the old values.
- Constructor parameters can be documented on the class, on `__init__` or both.
- `size.function-length` counts continuation lines in calls and literals; baseline entries still match.
- `docs.ignore-directive-reason` reports `# ty: ignore` comments without a reason.
- On Linux, `analyse` runs multi-file scans in up to eight worker processes. Median time fell from 62.0 s to 12.0 s on SQLAlchemy and from 72.0 s to 16.1 s on Django, with identical output and peak memory at 1.9 and 1.5 times the previous figure.

### Fixed

- `security.weak-crypto` catches MD5 and SHA-1 over passphrases and stops reporting hashes of fresh random bytes.
- `security.unsafe-yaml-load` accepts a fixed fallback between PyYAML's Python and C safe loaders.
- `dead-code.unused-private-attribute` counts reads through any receiver in the same file.
- `hook` with a baseline or Git base no longer reports file- or project-level findings from files outside the selected changes.
- `hook --diff <ref>` handles file names that Git quotes, such as non-ASCII names.
- Text piped to `--diff -` that isn't a patch now exits `2` instead of passing with nothing checked.
- `--diff=staged` exits `2` when a staged file also has unstaged edits; stage or stash them, or use `--diff=working-tree`.
- Piped patches count only added lines, plus the line above a change that only deletes, so context lines no longer report untouched code.
- `hook --diff` and `analyse --diff` read Git's output when `diff.mnemonicPrefix` is set; before, they passed with nothing checked. A patch piped with those prefixes exits `2`.
- `hook --diff` and `analyse --diff` check a changed file in full when Git shows it as binary, such as a path marked `-diff`; before, they skipped the file.
- An added line starting with `++` no longer hides later changes in the same file.
- Python files starting with a byte-order mark now analyse.
- Python source with a NUL byte gets a `parse-error` diagnostic even above the structural scan budget.
- Python files nested more than 320 levels deep get a `parse-error` diagnostic instead of crashing; some that analysed before now get it too.
- Five rules no longer crash on deeply nested expressions.

### Removed

- **BREAKING:** Five opt-in rules are retired after a precision review: `security.dangerous-function-call`, `security.django-raw-sql`, `security.github-actions-secrets-in-pr`, `security.header-injection` and `security.variable-import`. Remove them from config and inline suppressions; `UPGRADING.md` has the steps.

## v0.6.0 - 2026-11-29

A family release: all five gruff ports share the same machine-readable contracts, and the catalogue drops from 130 rules to 94. `UPGRADING.md` has the exact changes, rule lists and migration commands.

### Breaking changes

- **BREAKING:** Machine JSON moves to `gruff.analysis.v3` and `gruff.summary.v3`, with no v2 writer.
- **BREAKING:** `hook` output moves to `gruff.hook.v2`, and `hook` now exits `1` when a `--fail-on`, `--fail-on-new` or `--fail-on-diagnostics` gate trips.
- **BREAKING:** `list-rules --format json` replaces scalar `threshold` with a `thresholds` map.
- **BREAKING:** Per-command exit gates move from `minimumSeverity:` to `failOn:`; `gruff-py migrate-config --output gruff-py.migrated.yaml` renames the key, and `--dry-run` previews it.
- **BREAKING:** Baselines move to `gruff.baseline.v3` with line-free identities; carry reviews forward with `gruff-py analyse --migrate-baseline <old> --generate-baseline=<new>`.
- **BREAKING:** Sensitive-data findings can't be baselined, so use `sensitiveExclusions:`, and they default to `warning`.
- **BREAKING:** SARIF `partialFingerprints.gruffFingerprint` drops line numbers, so code-scanning alerts close and reopen once.
- **BREAKING:** Scores use the normalized family curve over all 12 pillars; recalibrate thresholds tuned on `0.5.x`.
- **BREAKING:** An empty or unreadable `--changed-ranges` exits `2` instead of scanning everything.
- **BREAKING:** Scans honour `.gitignore` and skip vendored directories, `dist` and `*.min.*` files; pass `--include-ignored` to scan them.
- **BREAKING:** Nine size and complexity rules report values between their limit and 1.5 times it as `advisory`.
- **BREAKING:** Docstring rules check private callables by default, and `docs.missing-param-doc` reports once per function.
- **BREAKING:** 36 rules are removed; their IDs exit `2` in suppressions, selections and rule flags, and their `rules:` blocks warn.
- **BREAKING:** 27 rules are now opt-in; enable one with `rules.<id>.enabled: true`.

### Changed

- `summary --group-by rule` shows mixed severities per rule.
- New `sensitiveExclusions:` entries each silence one reviewed sensitive-data match, with a required reason.
- Security and sensitive-data rules skip test, fixture and example paths, so secrets there go unreported.
- Bare `# nosec` and zizmor `ignore[unpinned-uses]` or `ignore[dangerous-triggers]` comments suppress the matching findings.
- Python files over 20,000 lines or 2,000,000 bytes skip AST rules but keep size, sensitive-data and config checks; tune this with `--deep-scan-budget`.
- Length rules count only code lines.
- Three or more copied tests in one container report as one finding.
- Naming, docs, complexity, secret, security and test-quality rules report fewer false positives.
- `--generate-baseline=PATH` names the output file; `--generate-baseline-path` still works but warns.

### Fixed

- `hook` matches `analyse` on duplicate findings and baseline identity.
- Correlated findings on one function are penalised once.
- Invalid `.gitignore` patterns no longer crash scans.
- Relative paths and baseline flags resolve from the launch directory.
- JSON and SARIF no longer leak absolute host paths.

### Known limitations

- No cross-port regression suite guards the `cryptography` scan speed-up from 522 s to 15 s.

## v0.5.0 - 2026-08-16

- **BREAKING:** Markdown-link sanitizers must be configured by exact label and URL target.
- **BREAKING:** `init --force` regenerates the config, keeping supported settings and refusing unsafe YAML or TOML.
- Reports rename `Scope` to `Scan context`, so scripts matching `Scope:` need updating.
- Unknown per-rule options warn and are dropped; `--strict-config` fails on them.
- `--fail-on` gates findings only, so parse errors still exit `2` with `--fail-on none`.
- The dashboard needs `--allow-public` for public binds.
- Raw-source rules still run on Python that fails to parse.
- Security taint covers more framework request accessors, and only a literal `usedforsecurity=False` silences weak-hash warnings.
- Dead-code, test-detection, PII-fixture and naming rules report fewer false positives.
- `size.file-length` no longer counts blank lines, comments or docstrings.
- Scans are 15-30% slower than 0.4.1.
- Known limitation: composite scores are still volume-sensitive.

## v0.4.1 - 2026-06-14

- New rules: `correctness.unsafe-numeric-coercion`, `correctness.substring-vocabulary-match`, `security.unsanitized-markdown-interpolation`, `design.runtime-sys-path-mutation` and `dead-code.exported-but-unreferenced`.
- Unknown rule keys warn by default; `--strict-config` makes them fail.
- New `migrate-config` command converts legacy YAML configs.

## v0.4.0 - 2026-06-11

- Security and test rules report fewer false positives.
- Narrow scans add a partial-context caveat to project rules.
- Text output shows how many findings display filters hide.
- Agent hooks accept `--exclude-rule`.

## v0.3.1 - 2026-06-09

- **BREAKING:** The analysis schema is now `gruff.analysis.v2`; replace `gruff-py.analysis.v1` in consumers.
- New `gruff-py hook` command emits `gruff.hook.v1`.
- New `static-analysis-redundant-test` rule reports tests that only restate same-file declarations.
- Diffs report file and class findings only when you touch their anchor or header.
- Text and summary output add composite grades and severity totals.

## v0.3.0 - 2026-06-02

- **BREAKING:** `complexity.npath` and `design.god-method` are removed; delete them from config and suppressions, then regenerate baselines.
- **BREAKING:** Rules take one threshold and severity instead of warning/error maps; rerun `gruff-py init --force`.
- `analyse` can scan changed regions by range, ref or diff.
- New `check-ignore` command reports whether and why a path is ignored.
- `paths.ignore` applies to walks, explicit files and diffs, and `--include-ignored` can't override it.
- New supply-chain and sensitive-data checks, with recalibrated naming, test and waste rules.

## v0.2.0 - 2026-05-28

- **BREAKING:** `--fail-on` defaults to `advisory`; pass `--fail-on error` for the old behaviour.
- **BREAKING:** Summary `pillars` is a row list under `gruff.summary.v2`; iterate the rows instead of calling `.items()`.
- **BREAKING:** Configs need the `gruff-py.config.v0.1` schema; run `gruff-py init --force` for YAML or add the schema line to TOML.
- **BREAKING:** `naming.parameter-type-name` is removed; delete it from config.
- `minimumSeverity` sets per-command severity gates.
- JSON findings add a line-insensitive `stableIdentity`.
- `summary --group-by=rule` and `list-rules <rule_id>` help triage noisy runs.

## v0.1.1 - 2026-05-24

- **BREAKING:** `test-quality.testdox-readability` is removed; delete it from config.
- **BREAKING:** Baseline flags reject positional paths; use `--baseline-path` or `--generate-baseline-path`.
- New `gruff-py init` command writes a default config.
- Baselines can be read, applied and generated.
- New `modernisation.f-string-candidate` rule.

## v0.1.0 - 2026-05-23

First public release: a Python analyser in the gruff family, with baseline fingerprints that match gruff-php.

- 116 rules covering size, complexity, maintenance, dead code, naming, docs, security, tests and design.
- Text, JSON, HTML, Markdown, GitHub annotation, hotspot and SARIF 2.1.0 output.
- YAML or TOML config and a local dashboard.
