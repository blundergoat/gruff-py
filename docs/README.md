# gruff-py docs

These pages extend the top-level README.

## Core Docs

- [Mission](mission.md) - why gruff-py exists: govern AI-generated code for human sign-off.
- [Configuration](configuration.md) - config discovery, schema, allowlists, and rule overrides.
- [Rules](rules.md) - generated rule IDs, severities, thresholds, and remediation guidance.
- [Output Formats](output-formats.md) - text, JSON, HTML, Markdown, GitHub annotations, hotspot, and SARIF.
- [Coding-Agent Hook](agent-hook.md) - changed-region commands for local agent governance.
- [CI Integration](ci-integration.md) - GitHub Actions, SARIF upload, baselines, and diff flags.
- [Dashboard](dashboard.md) - local dashboard flags, controls, and safety notes.
- [Upgrading](../UPGRADING.md) - what each release line breaks, and how to go back.
- [Releasing](releasing.md) - maintainer-only: release checks and packaging notes.

## Task Docs

- [Triage](triage.md) - read a noisy run with `summary --group-by=rule` instead of scrolling findings.
- [Explain](explain.md) - inspect one rule's defaults, options, escape hatches, and related rules.
- [Reporting](reporting.md) - stable link target that routes to the pages above.

## Shared Contract

gruff-py is one of five gruff ports (`gruff-go`, `gruff-php`, `gruff-py`,
`gruff-rs`, and `gruff-ts`) that share machine-readable contracts and CLI
conventions. The shared contract lives in the gruff workspace and is not
published; these pages and the top-level README document the behaviour it
governs.
