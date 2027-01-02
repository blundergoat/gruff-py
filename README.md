# gruff-py

`gruff-py` is the Python port of **gruff**, a static quality analyser built to keep AI-generated code legible, safe, and reviewable. It walks Python projects, scores findings across quality pillars, and outputs reports for terminals, CI annotations, SARIF code scanning, static HTML, and a local dashboard.

## What A Passing Test Can Miss

This test should check that `deliver` calls `run` once. It passes, but it never calls `deliver`:

```python
def test_it():
    service = Mock()
    service.run()
    service.run.assert_called_once()
```

It calls the mock itself, then confirms that the mock was called. `gruff-py` reports it:

```text
- [warning] test_delivery.py:8 test-quality.mock-only-test - Test 'test_it' only exercises mocks - no real code is called.
```

When the test calls `deliver` instead, it fails, because `deliver` calls the wrong method. [Try the full example](#try-it-on-a-passing-test).

## Mission

A coding agent wrote the change, and a person who did *not* write it has to review and trust it. Every rule, severity, and score serves that reviewer, not abstract style. Wired into a coding-agent hook, gruff-py **guides** the agent with advisory findings and **gates** it with `--fail-on` warning and error findings so changes stay:

- **Legible enough to verify** — a reviewer can follow the control flow and confirm it does what was asked, without holding the whole function in their head.
- **Secure where the eye fails** — it flags the dangerous patterns and leaked secrets human review is worst at catching, because those are the failures the eye skips.
- **Tested for real, not padded** — it rewards tests that exercise behaviour and flags low-signal ceremony (assertion-free tests, tautologies, mock-only theatre) that inflates coverage without earning trust.

Doc comments are mandatory, even on a private one-liner. Agents often write code that looks like it works while misreading the requirement; stating intent, usage, contract, and failure behaviour gives the reviewer something to check the code against, and a mismatch is itself a reason to look closer.

gruff-py is heuristic static analysis. It complements `ruff`, `mypy`, `pytest`, security scanners, and human review; it does not replace them. [docs/mission.md](https://github.com/blundergoat/gruff-py/blob/main/docs/mission.md) has the full statement.

## Status At A Glance

| Field | Value |
| --- | --- |
| Release line | `0.9.0` |
| Runtime | Python `3.11+` |
| Package | `gruff-py` |
| Import package | `gruffpy` with `py.typed` |
| Binary | `gruff-py` |
| Rule catalogue | Generated from `RuleRegistry.defaults()`; see [Rules](https://github.com/blundergoat/gruff-py/blob/main/docs/rules.md) |
| Primary config | `.gruff-py.yaml`; `[tool.gruff-py]` in `pyproject.toml` is also supported |
| Analysis schema | `gruff.analysis.v3` |
| Baseline schema | `gruff.baseline.v4` for new saves, `gruff.baseline.v3` for older input; `gruff-py.baseline.v1` and `gruff.baseline.v1` fail closed with a migration command |
| Severity gate | `--fail-on` with `none`, `advisory`, `warning`, `error`; project default via `failOn:` in `.gruff-py.yaml` / `pyproject.toml` |
| Dashboard | `127.0.0.1:8765` by default |

Finding fingerprints are 16-character SHA-256 prefixes kept byte-compatible with `gruff-php` wherever rule and finding identities match. Analysis JSON uses the shared `gruff.analysis.v3` schema, while hotspot and config schemas stay language-prefixed (`gruff-py.*`).

Each JSON finding also includes `stableIdentity`, a line-insensitive companion to `fingerprint` that lets baselines and external diff tools match the same logical finding across line shifts. See [`docs/output-formats.md`](https://github.com/blundergoat/gruff-py/blob/main/docs/output-formats.md#finding-identity) for the exact fields hashed into each identity.

## Requirements

- Python `3.11+`.
- `uv` for source-checkout development.
- Git only for diff and branch-review modes.
- Optional external mutation tooling only when mutation flags are explicitly used.

## Install

Install as a project dev dependency:

```bash
uv add --dev gruff-py
uv run gruff-py summary .
```

From a source checkout:

```bash
uv sync
uv run gruff-py --help
./bin/gruff-py --help
```

## Quick Start

Run the first scan from your project root. Gruff uses its built-in defaults when the project has no configuration.

```bash
uv run gruff-py summary .

# Explore without failing because of findings.
uv run gruff-py analyse src/ --fail-on none

# Gate on warning and error findings.
uv run gruff-py analyse src/ --fail-on warning

# Check your unstaged edits. If git fails, the command fails too, instead of passing on an empty patch.
(set -o pipefail; git diff | uv run gruff-py analyse --diff - --fail-on warning)

# Check a coding agent's edits. Low-confidence findings are reported but do not fail the check.
uv run gruff-py hook --diff working-tree --fail-on warning --min-confidence medium .

# Emit SARIF for code scanning.
uv run gruff-py analyse src/ --format sarif --fail-on none > gruff.sarif

# Generate a fresh-start baseline.
uv run gruff-py analyse src/ --generate-baseline

# Start the local dashboard.
uv run gruff-py dashboard src/ --report-interactive
```

Open `http://127.0.0.1:8765/` for the dashboard.

### Try It On A Passing Test

This example needs only `uv` and an empty folder, so nothing in your own project changes. It was checked with gruff-py `0.9.0` and pytest `9.2.0`.

Here `deliver` should call `run` once. Save this as `test_delivery.py`:

```python
from unittest.mock import Mock


def deliver(service):
    service.stop()


def test_it():
    service = Mock()
    service.run()
    service.run.assert_called_once()
```

Run the test, then scan it:

```bash
uvx pytest@9.2.0 -q test_delivery.py
uvx gruff-py@0.9.0 analyse test_delivery.py --include-rule test-quality.mock-only-test --fail-on none
```

pytest prints `1 passed`. The scan reports the warning on line 8. `--include-rule` shows only this check. A normal scan also finds it, because the check is on by default. The exit code is `0` because of `--fail-on none`, so read the findings.

Now let the test call the real function, and keep the expectation:

```diff
     service = Mock()
-    service.run()
+    deliver(service)
     service.run.assert_called_once()
```

Run both commands again. The warning is gone and the test fails, because `deliver` never calls `run`. `gruff-py` reads the code and does not run the test, so a clean scan does not mean the test passes. Fix `deliver`:

```diff
 def deliver(service):
-    service.stop()
+    service.run()
```

Now the test passes and the scan stays clean. For this repair and another one for tests with no cases, see [Pytest repairs](https://github.com/blundergoat/gruff-py/blob/main/docs/explain.md#pytest-repairs).

## Commands

| Command | Purpose |
| --- | --- |
| `init` | Write a compact [`.gruff-py.yaml`](docs/configuration.md) that inherits rule defaults. |
| `analyse [paths...]` | Run the analyser and print findings. |
| `summary [paths...]` | Print compact score, pillar, rule, and file summaries. |
| `report [paths...]` | Render an HTML or JSON report to stdout or `--output`. |
| `list-rules [rule-id]` | Print rule metadata as text or JSON; pass a rule id for explain mode. |
| `check-ignore [paths...]` | Report whether each path is ignored, and why (exit codes mirror `git check-ignore`). |
| `hook [paths...]` | Emit `gruff.hook.v2` JSON for a coding-agent hook. Use `--diff staged` for changes against `HEAD`, `--diff unstaged` for changes against the index, or `--diff -` to check changed lines from stdin. |
| `migrate-config` | Rewrite legacy config keys to the current schema; `--dry-run` prints the diff. |
| `dashboard [paths...]` | Serve the local browser dashboard. |
| `completion [shell]` | Print a shell completion script. |
| `list`, `help` | Show command lists and command-specific help. |

Global options mirror the broader gruff CLI surface: `--silent`, `--quiet`, `--version`, `--ansi` / `--no-ansi`, `--no-interaction`, and `--verbose`.

On `analyse` and `report`, `--profile default` keeps the configured rules and score, just like omitting the flag. `--profile security` enables security and sensitive-data rules even when project settings disable them. CLI filters then narrow the selection. Only pillars with active rules count toward the grade. The command exits with code `2` if the filters remove every rule or `--include-rule` names a rule outside the profile. If a filtered save would discard unchecked reviews, it exits `2` and preserves the baseline. Use a separate filename for the filtered scan, or pass `--force` to discard those reviews.

## Output Formats

In the JSON analysis report, `paths.extensions.py.paths.scanned` lists the project-relative paths counted in `paths.analysedFiles`, sorted with each file listed once.

`analyse --format <fmt>` accepts:

| Format | Use it for |
| --- | --- |
| `text` | Human terminal output. |
| `json` | Full `gruff.analysis.v3` report. |
| `html` | Self-contained inspection report. |
| `markdown` | Pull-request or issue comment summary. |
| `github` | GitHub Actions workflow annotations. |
| `hotspot` | `gruff-py.hotspot.v1` file-offender JSON. |
| `sarif` | SARIF 2.1.0 for code scanning. |

`report --format <fmt>` accepts `html` and `json`.

Both `analyse` and `summary` use the project’s `gruff-baseline.json`. To see reviewed findings, run `gruff-py summary --no-baseline .`. To use another file, run `gruff-py summary --baseline reviews.json .`.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Run completed and no finding met `--fail-on`. |
| `1` | At least one finding met `--fail-on`. |
| `2` | Fatal diagnostic such as input, parse, configuration, baseline, or diff failure. |

`--fail-on` gates findings only. A parse error is a fatal diagnostic and exits
`2` even with `--fail-on none`; `none` makes findings report-only, not
diagnostics.

`analyse` defaults to `--fail-on advisory`. Set
`failOn.analyse` in `.gruff-py.yaml` to change the default
per-project (see [docs/configuration.md](https://github.com/blundergoat/gruff-py/blob/main/docs/configuration.md#severity-gate)).

## CI Usage

Generic CI command:

```bash
uv run gruff-py analyse src tests --format github --fail-on warning
```

SARIF jobs can write an artifact for code scanning:

```bash
uv run gruff-py analyse src tests --format sarif --fail-on none > gruff-py.sarif
```

Use `--no-baseline` on security gates, so a finding already recorded in the adoption baseline still fails the run.

## Configuration

To share rule settings, optionally create `.gruff-py.yaml` in the project root.

```bash
uv run gruff-py init
uv run gruff-py summary .
```

Settings are loaded in this order:

1. `--config <path>`
2. `.gruff-py.yaml` in the project root
3. `[tool.gruff-py]` in `pyproject.toml`
4. Built-in defaults

Example `.gruff-py.yaml`:

```yaml
schemaVersion: gruff-py.config.v0.1

paths:
  ignore:
    - "tests/fixtures/**"

selection:
  excludeRules:
    - docs.missing-module-docstring

rules:
  size.file-length:
    threshold: 900
    severity: error
```

See [Configuration](https://github.com/blundergoat/gruff-py/blob/main/docs/configuration.md) for the full shape.

## Rules And Pillars

[`docs/rules.md`](https://github.com/blundergoat/gruff-py/blob/main/docs/rules.md) is generated from `RuleRegistry.defaults()` and lists every rule ID, pillar, default, and remediation note. Check that the committed copy is current without rewriting it:

```bash
uv run python -m gruffpy.command.rule_docs --check docs/rules.md
```

The schema reserves `coupling`, `architecture` and `mutation`. None has built-in rules in `0.9.0`.

`modernisation` and `maintainability` also have no built-in rules.
Under the default profile, both score 100 and count toward the composite whenever the scan evaluates at least one file.
The security profile excludes both.

## Baselines And Changed-Code Scans

Baselines suppress reviewed findings by a line-free identity and a count, so an unrelated edit
that shifts line numbers does not re-open reviewed debt:

```bash
uv run gruff-py analyse src/ --generate-baseline
uv run gruff-py analyse src/ --baseline gruff-baseline.json --fail-on warning
uv run gruff-py analyse src/ --no-baseline --fail-on none
```

Run `analyse . --generate-baseline` to save `gruff-baseline.json` at the project root. The next scan loads it automatically. In a folder shared with another Gruff tool, use a separate filename for each tool. For example, save with `--generate-baseline gruff-py-baseline.json` and load with `--baseline gruff-py-baseline.json`. Both paths start in the directory where you run the command.

The receipt counts accepted occurrences. Sensitive findings and findings whose symbol contains `#` stay visible and count towards the exit status. Only these unsaved findings can trip `--fail-on` during a successful save.

A narrower scan that would drop unchecked reviews exits `2` and leaves the file unchanged. Rerun the original scan or use `--force` if you intend to discard those reviews. Changed-line scans cannot save a baseline, even with `--force`.

Changed-code scans are changed-region aware: a finding is kept when its location
or enclosing function/class overlaps the changed hunk. JSON output reports the
findings excluded as out of scope at `summary.suppressedFindings` and
`diff.filteredFindings`.

```bash
uv run gruff-py analyse --format json --changed-ranges "3-3,8-10" src/foo.py
uv run gruff-py analyse --format json --since HEAD src/foo.py
git diff --no-relative -- src/foo.py | uv run gruff-py analyse --format json --diff - src/foo.py
```

Narrow path scans that leave project-wide rules enabled include a partial-context
caveat in JSON run metadata and text output because conclusions can differ from
a full-project scan.

`--exclude-rule`, `--include-rule`, `--exclude-pillar`, and `--include-pillar` are execution-level:
the excluded rules do not run, so the score and the exit code move with them. `--include-rule` runs the
rules you name for that command, even if project settings turn them off or exclude them, and
`--exclude-rule` on the same command still wins. Display filters such as
`--min-severity`, `--hide-rule`, and `--show-rule` reduce rendered `analyse` output without changing
which rules execute, the score, or the exit code. Text output discloses when findings are hidden by
these filters.

## Dashboard

```bash
uv run gruff-py dashboard src/ --host 127.0.0.1 --port 8765 --report-interactive
```

The dashboard serves a local browser UI for repeated scans. It has no
authentication and is intended for local development. Non-loopback hosts are
refused unless you pass `--allow-public`; that acknowledgment warns that remote
users can scan any directory readable by the server process. See
[Dashboard](https://github.com/blundergoat/gruff-py/blob/main/docs/dashboard.md) for supported controls and safety notes.

In polyglot repositories, `gruff-go`, `gruff-php`, and `gruff-py` all default to port `8765` (`gruff-rs` uses `8766` and `gruff-ts` `8767`); pass `--port` when running several dashboards at once.

## Trust Boundary

Default scans are local source inspections. `gruff-py` parses Python source and selected project metadata; it does not execute target application code, run tests, query vulnerability feeds, or contact package registries. Git is used only for explicit diff modes. External mutation tooling is used only when explicitly requested by mutation flags. Sensitive-data previews are redacted before they reach terminal, JSON, SARIF, GitHub, Markdown, hotspot, or HTML output.

## Stability Contract

Through the `0.x` line, rule IDs, finding fingerprints, baseline identity, `gruff.analysis.v3`, `gruff.summary.v3`, `gruff.baseline.v4`, `gruff-py.hotspot.v1`, `gruff.hook.v2`, SARIF rendering, and CLI exit semantics are compatibility-sensitive. Before `1.0`, a minor bump (such as `0.5.x` to `0.6.0`) may break them; every break carries a `BREAKING:` marker and a migration path in [`CHANGELOG.md`](https://github.com/blundergoat/gruff-py/blob/main/CHANGELOG.md), and [`UPGRADING.md`](https://github.com/blundergoat/gruff-py/blob/main/UPGRADING.md) explains how to migrate or pin back.

## How It Compares

| Tool | Relationship |
| --- | --- |
| `ruff` | Fast linting and formatting. `gruff-py` adds scoring, baselines, reports, dashboard, and project-quality rules. |
| `mypy` / Pyright | Type checking. `gruff-py` does not prove type correctness. |
| `pytest` | Runtime tests. `gruff-py` can flag test-quality smells but does not prove behavior. |
| Bandit / Semgrep / vulnerability scanners | Security-focused checks. `gruff-py` reports local static signals and does not replace specialized scanners. |
| Vulture / dead-code tools | Focused unused-code detection. `gruff-py` includes broader quality scoring and reporting. |

## Development

```bash
uv sync --extra dev
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src
uv run pytest
make check
```

`make check` uses the `lint` target, which runs `ruff check --fix`. Use the explicit commands above when you need non-mutating release verification.

## Documentation

- [Mission](https://github.com/blundergoat/gruff-py/blob/main/docs/mission.md)
- [Documentation index](https://github.com/blundergoat/gruff-py/blob/main/docs/README.md)
- [Upgrading](https://github.com/blundergoat/gruff-py/blob/main/UPGRADING.md)
- [Changelog](https://github.com/blundergoat/gruff-py/blob/main/CHANGELOG.md)
- [Configuration](https://github.com/blundergoat/gruff-py/blob/main/docs/configuration.md)
- [Rules](https://github.com/blundergoat/gruff-py/blob/main/docs/rules.md)
- [Output formats](https://github.com/blundergoat/gruff-py/blob/main/docs/output-formats.md)
- [Coding-agent hook](https://github.com/blundergoat/gruff-py/blob/main/docs/agent-hook.md), including [how to check that edits are scanned](https://github.com/blundergoat/gruff-py/blob/main/docs/agent-hook.md#check-that-edits-are-scanned)
- [CI integration](https://github.com/blundergoat/gruff-py/blob/main/docs/ci-integration.md)
- [Triage a noisy run](https://github.com/blundergoat/gruff-py/blob/main/docs/triage.md)
- [Explain a rule](https://github.com/blundergoat/gruff-py/blob/main/docs/explain.md)
- [Reports](https://github.com/blundergoat/gruff-py/blob/main/docs/reporting.md)
- [Dashboard](https://github.com/blundergoat/gruff-py/blob/main/docs/dashboard.md)
- [Release checklist](https://github.com/blundergoat/gruff-py/blob/main/docs/releasing.md)
- [Contributing](https://github.com/blundergoat/gruff-py/blob/main/CONTRIBUTING.md)
- [Code of Conduct](https://github.com/blundergoat/gruff-py/blob/main/CODE_OF_CONDUCT.md)
- [Security](https://github.com/blundergoat/gruff-py/blob/main/SECURITY.md)
- [Support](https://github.com/blundergoat/gruff-py/blob/main/SUPPORT.md)

## Author

Built by [Matthew Hansen](https://www.blundergoat.com/about).

## License

[MIT](https://github.com/blundergoat/gruff-py/blob/main/LICENSE.md)
