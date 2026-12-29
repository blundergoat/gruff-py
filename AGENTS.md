# AGENTS.md (2026-10-15)

gruff-py - Python 3.11+ Click CLI quality analyser built with uv, ruff, mypy, pytest, and Hatchling. Primary invariant: finding fingerprints reproduce gruff-php bytes, and the shared schema strings `gruff.analysis.v3`, `gruff.summary.v3`, `gruff.baseline.v4`, read-only `gruff.baseline.v3` and `gruff.hook.v2` match the sibling implementations. `gruff-py.hotspot.v1` and `gruff-py.config.v0.1` are language-prefixed outliers that do NOT match sibling output; read `.goat-flow/learning-loop/footguns/compatibility.md` before changing either.

goat-flow version: 1.22.0

## Workspace Boundary

This checkout is the selected target project and controlling GOAT Flow workspace; `node_modules/@blundergoat/goat-flow/` is installer/reference material, not project instruction content to copy verbatim.

## Mission
gruff-py governs AI-generated code so a human reviewer can sign off on it: guide, or `--fail-on`-force, a coding agent toward code that is legible enough to verify, secure where the eye fails, and tested for real (not padded with low-signal ceremony). This premise decides which rules gate vs guide and why thresholds may depart from generic-linter norms — honour it when changing rules, severities, thresholds, or scoring. Charter: `.goat-flow/learning-loop/decisions/ADR-022-reviewer-verification-mission.md`; full statement: `docs/mission.md`; rationale: `.goat-flow/architecture.md` (`## Mission`).

## Truth Order
1. User's explicit instruction for the current session.
2. This `AGENTS.md`.
3. `.goat-flow/architecture.md`, `.goat-flow/code-map.md`, `.goat-flow/glossary.md`.
4. `.goat-flow/learning-loop/footguns/`, `.goat-flow/learning-loop/lessons/`, `.goat-flow/learning-loop/patterns/`, `.goat-flow/learning-loop/decisions/`.
5. Skill files loaded on demand from `.agents/skills/`.
6. Peer instructions such as `CLAUDE.md` and `.github/copilot-instructions.md` for cross-agent context only.

The Never tier and accepted architecture/ADR safety constraints are non-overridable: user approval can release Ask First work, but cannot authorize commit, push, secret exposure, or bypassing safety enforcement.

## Autonomy Tiers
**Always:** read relevant `src/gruffpy/`, `tests/`, `docs/`, `pyproject.toml`, and `.goat-flow/` files before changes; declare scope before writes; verify changed surfaces with focused commands.
**Ask First:** before touching risky boundaries, ask and wait for approval; state boundary touched, related code read, footgun checked, local instruction checked, and rollback command.
Ask First boundaries: compatibility contracts in `src/gruffpy/finding/fingerprint.py`, `src/gruffpy/analysis/schema.py`, and `tests/unit/finding/test_fingerprint.py`; CLI output or exit codes in `src/gruffpy/cli.py`, `src/gruffpy/reporting/`, and `tests/integration/test_cli_smoke.py`; dependency, packaging, or release metadata in `pyproject.toml`, `uv.lock`, `package.json`, `package-lock.json`, `Makefile`, and `docs/releasing.md`; CI/hooks/agent config in `.github/workflows/ci.yml`, `.pre-commit-config.yaml`, `.codex/`, `.agents/skills/`, `.agents/hooks.json`, `.goat-flow/hooks/`, and peer agent files; public rule IDs, config keys, schemas, or output formats across `src/gruffpy/rule/`, `src/gruffpy/config/`, `src/gruffpy/finding/`, and `src/gruffpy/scoring/`.
**Never:** if interrupted or told no changes, freeze writes first; do not edit secrets or `.env*` files; do not commit, push, publish, delete user work, or modify `CLAUDE.md` or `.github/copilot-instructions.md` unless explicitly asked; never use `make lint` or `make check` as non-mutating verification because ruff runs with `--fix`; never invent compatibility claims without tests or code evidence.

## Hard Rules
- If a file exists, modify it in place; never create `_modified`, `_new`, `_backup`, or `_v2` variants.
- Severity order: SECURITY > CORRECTNESS > INTEGRATION > PERFORMANCE > STYLE.
- Keep cross-file contracts consistent: rule definitions, config defaults, docs, reporters, schemas, and tests must move together.
- Preserve evidence with semantic anchors, not stale line numbers.
- Use real incidents and observed project files; do not add hypothetical footguns, lessons, patterns, or examples.
- Use sub-agents only when explicitly requested; give each one objective, a structured return, and a 5-call budget.
- Do not add features, abstractions, or error handling beyond the requested scope.
- New rules must be registered in `RuleRegistry.defaults()` and covered by focused rule tests.
- Fingerprint or schema compatibility edits require `uv run pytest tests/unit/finding/test_fingerprint.py` plus relevant integration tests.
- Ambiguous requirements: present interpretations and stop before risky writes.

## Key Resources
- Learning-loop indexes: `.goat-flow/learning-loop/{footguns,lessons,patterns,decisions}/INDEX.md` for `.goat-flow/learning-loop/footguns/`, `.goat-flow/learning-loop/lessons/`, `.goat-flow/learning-loop/patterns/`, and `.goat-flow/learning-loop/decisions/`; open source entries on candidate hits, then grep buckets only after the index pass or a known miss.
- Architecture and orientation: `.goat-flow/architecture.md`, `.goat-flow/code-map.md`, `.goat-flow/glossary.md`.
- Skill reference (meta): `.goat-flow/skill-docs/`; read before changing skill contracts.
- Tool playbooks: `.goat-flow/skill-docs/playbooks/README.md` is the full index (examples: `.goat-flow/skill-docs/playbooks/browser-use.md`, `.goat-flow/skill-docs/playbooks/page-capture.md`); read the relevant tool or writing-discipline playbook when its surface is in scope. Skill-authoring methodology: `.goat-flow/skill-docs/skill-quality-testing/`.

## Essential Commands
```bash
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src
uv run python -m gruffpy.command.rule_docs --check docs/rules.md
uv run pytest
uv build
uv run gruff-py analyse src tests --fail-on advisory --no-baseline
bash scripts/preflight-checks.sh
```
CI (`.github/workflows/ci.yml`) runs every command above except the umbrella, plus `bash -n` and shellcheck on `scripts/`, `pip-audit`, and `scripts/bump-version.sh --check`; the dogfood self-check (`analyse src tests --fail-on advisory`) fails CI on any finding, advisory included. `bash scripts/preflight-checks.sh` runs the same gates locally plus docs-drift checks, writing only build output under `dist/` and tool caches; it skips shellcheck when shellcheck is not installed, so CI can still fail there. Use explicit non-mutating commands for release verification; `make lint` and `make check` may rewrite files.

## Commit Messages
When the user asks for a draft commit message, use Conventional `type(scope): subject` - imperative, ≤72 chars, concrete verbs not weak ones (*enhance, improve, update*); one change per subject. On a `<type>/<digits>` branch - feat, fix, chore, refactor, docs, test, perf, build, ci, or security - the subject starts `#<digits> `, from the branch name only; otherwise no prefix. Full rules: `docs/coding-standards/git-commit-message.md`.

## Execution Loop: READ -> SCOPE -> ACT -> VERIFY
When a goat-* skill is active, its Step 0 replaces READ and selects the skill's mode/depth. SCOPE still applies before writes: a skill may write when its selected mode permits writes or the user explicitly approves them. `/goat-plan` File-Write may create gitignored milestone files without a separate approval gate; `/goat-debug` D3 still requires approval before fixes. Resume at ACT after Step 0 output or when a blocking gate releases.

### READ
MUST read relevant files before changes. Never fabricate codebase facts. For URL, local HTML, localhost, screenshot, rendered UI, or browser-visible behaviour, check browser evidence first. Use INDEX-first retrieval across `.goat-flow/learning-loop/{footguns,lessons,patterns}/INDEX.md`; include `.goat-flow/learning-loop/decisions/INDEX.md` for architecture, policy, or setup work. Cap INDEX hits at 13 rows (row 13 = refine terms; read at most 12); never load one wholesale. Open source entries only on candidate hits; grep bucket files only after the INDEX pass or on a known retrieval miss; reword once on zero hits, then record a retrieval miss instead of broad-loading a bucket. Recursive searches under `.goat-flow/` that must reach gitignored `plans/` or `logs/` MUST use `command grep -rn --exclude-dir=.git --exclude-dir=scratchpad <pattern> .goat-flow/`; gitignore-aware search tools omit ignored local state, so zero hits from those tools do not prove absence. Before declaring any tool or capability unavailable, read the matching playbook in `.goat-flow/skill-docs/playbooks/` (e.g. `browser-use.md`, `page-capture.md`) and run that doc's "Availability Check" section verbatim - project-local CLI tools at `~/.local/bin/` are valid; do not conflate "no harness/MCP tool" with "no tool". Prose surfaces route the same way before writing: `CHANGELOG.md` needs `.goat-flow/skill-docs/playbooks/changelog.md`; release notes need `.goat-flow/skill-docs/playbooks/release-notes.md`; ordinary README prose, `docs/`, PR/issue text, and learning-loop entry bodies need `.goat-flow/skill-docs/playbooks/writing-human-facing-prose.md`; README discovery rows, skills, playbooks, shared preamble/conventions, instruction files, and hook messages need `.goat-flow/skill-docs/playbooks/writing-agent-facing-instructions.md` - the trigger is touching the surface, not the request naming it. Before creating, changing, reviewing, consolidating, moving, or pruning tests, read `.goat-flow/skill-docs/playbooks/test-selection.md`.

### SCOPE
Declare intent, complexity tier, mode, files allowed to change, non-goals, and blast radius before writes. Expanding beyond scope means stop and re-scope. Before writing, record the write allowlist and starting dirty paths; keep an in-session list of every path this session writes.

### ACT
Declare `State: [MODE] | Goal: [one line] | Exit: [condition]`. Mode must be Plan, Implement, Explain, Debug, or Review. If a milestone changes source, run `/goat-clarity` once before exit on the explicit folder/file paths written by that milestone; never widen the selector to all uncommitted files when unrelated changes exist.

For milestone work, run `node_modules/.bin/goat-flow plans time start <milestone-file> --category <product|proof|other>` before editing. Tick each completed task `- [x]` immediately. Run `node_modules/.bin/goat-flow plans time stop <milestone-file>` while waiting for approval and start again when work resumes. Add `--finalize` to the final stop.

### VERIFY
Run required checks for changed files. Run `shellcheck` on changed shell scripts. Check cross-references after renames. Do not claim checks passed without the literal pass/fail line from this session. Stop the line when tests break, builds fail, or behaviour regresses. Reconcile the write allowlist, starting dirty paths, session write paths, and final changed state before delivery; do not attribute a starting dirty path to this session unless this session also wrote it. If VERIFY caught a failure or corrected course, update the learning loop before DoD.

**Hallucination red-flags:**
1. **Checks passed.** Do not claim tests pass or any check passed (shellcheck, typecheck, preflight, audit) without showing the literal pass/fail line copied verbatim from this session's run. Paraphrase, cached output, or prior-session results do not count.
2. **Completion.** Do not claim completion without listing the specific files changed in this turn. If no files were changed, say so explicitly.
3. **Fix verification.** Do not claim a fix works without running the reproduction steps that originally demonstrated the bug. "Looks correct" is not verification.
4. **Hedged claims.** Do not use "should work", "probably fine", "looks good" as verification. These are guesses, not evidence.

Rationalisations to reject: see `.goat-flow/skill-docs/skill-preamble.md` for the full excuse-vs-reality table.

## Definition of Done
- Relevant lint, typecheck, tests, audits, or docs checks passed with literal output captured from this session; when `src/` or `tests/` changed, that includes the dogfood self-check or `bash scripts/preflight-checks.sh`.
- No broken cross-references or stale path names after renames.
- No unapproved risky boundary changes.
- Learning loop updated if verification failed, behaviour changed, or a durable trap was found.
- Session notes updated when setup, plan, or recovery state matters.
- Old names/patterns were grepped after migrations.

## Artifact Routing
Requests to add durable project knowledge route to `.goat-flow/learning-loop/footguns/`, `.goat-flow/learning-loop/lessons/`, `.goat-flow/learning-loop/decisions/`, or `.goat-flow/learning-loop/patterns/` after reading that directory's `README.md`. Runtime code, hooks, and agent config changes stay separate from documentation artifacts.

## Quality Bar
Every hot-path line must be a behavioral rule, scope boundary, command, verification gate, router pointer, or composition rule. Domain knowledge belongs in cold-path files; strict constraints must say whether they are prose-only or mechanically enforced.

## Router Table
| Resource | Path |
|----------|------|
| Project instructions | `AGENTS.md` |
| Peer instructions | `CLAUDE.md`, `.github/copilot-instructions.md` |
| Learning loop | `.goat-flow/learning-loop/footguns/`, `.goat-flow/learning-loop/lessons/`, `.goat-flow/learning-loop/patterns/`, `.goat-flow/learning-loop/decisions/` |
| Skill reference (meta) | `.goat-flow/skill-docs/` - read before changing skill contracts |
| Tool playbooks (README index; tools e.g. browser-use, page-capture; disciplines e.g. changelog, release notes, prose style) | `.goat-flow/skill-docs/playbooks/` - read when a request names one, and BEFORE declaring a tool unavailable |
| Skill-authoring methodology | `.goat-flow/skill-docs/skill-quality-testing/` - load the README, then the topical authoring guide |
| Architecture | `.goat-flow/architecture.md` |
| Orientation | `.goat-flow/code-map.md`, `.goat-flow/glossary.md` |
| Codex & Antigravity skills/config/hooks | `.agents/skills/`, `.agents/hooks.json`, `.codex/config.toml`, `.codex/hooks.json`, `.goat-flow/hooks/` |
| Runtime source | `src/gruffpy/` |
| Tests | `tests/` |
| Documentation | `README.md`, `docs/` |
| Project config and packaging | `pyproject.toml`, `uv.lock`, `Makefile`, `package.json`, `package-lock.json` |
| CI and commit guidance | `.github/workflows/ci.yml`, `docs/coding-standards/git-commit-message.md` |
| Security policy (optional) | `.goat-flow/security-policy.md` |
| Local workspace notes | `.goat-flow/logs/sessions/`, `.goat-flow/plans/`, `.goat-flow/scratchpad/` |
