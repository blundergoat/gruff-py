"""``security.github-actions-unpinned-action`` - workflow step pins an action to a mutable ref.

Fires on GitHub Actions workflow files (``.github/workflows/*.yml`` /
``*.yaml``) whose ``uses:`` steps reference a third-party action by a movable
tag or branch (``some-org/action@v4``, ``@main``) instead of a full-length
commit SHA. A moved tag silently swaps the executed code, so SHA-pinning is
the only review-verifiable supply-chain control. GitHub-owned ``actions/*`` and
``github/*`` orgs, the project's own owner, local ``./`` actions, and
``docker://`` references are exempt.
"""

import re

from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity
from gruffpy.parser.analysis_unit import AnalysisUnit
from gruffpy.rule.context import RuleContext
from gruffpy.rule.definition import RuleDefinition
from gruffpy.rule.rule import SourceTextRule
from gruffpy.rule.security._github_actions_helper import is_workflow_file, repository_owner, source_line
from gruffpy.rule.security._security_metadata import finding_security_metadata

_USES_RE = re.compile(r"^\s*-?\s*uses:\s*[\"']?(?P<spec>[^\"'\s#]+)[\"']?", re.MULTILINE)
# Repositories that use SHA-256 have 64-character commit ids.
_SHA_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_FIRST_PARTY_ORGS: frozenset[str] = frozenset({"actions", "github"})


class GithubActionsUnpinnedActionRule(SourceTextRule):
    """Flag workflow `uses:` steps pinned to a mutable tag/branch instead of a commit SHA."""

    ID = "security.github-actions-unpinned-action"

    def definition(self) -> RuleDefinition:
        """Describe the unpinned-action rule as a high-confidence posture warning.

        High confidence reflects the exact check for a full-length commit SHA; WARNING reflects supply-chain risk rather than a known exploit.

        Returns:
            Definition for the github-actions-unpinned-action rule under the
            security pillar.
        """
        return RuleDefinition(
            id=self.ID,
            name="Unpinned GitHub Actions reference",
            pillar=Pillar.SECURITY,
            tier=RuleTier.V01,
            default_severity=Severity.WARNING,
            confidence=Confidence.HIGH,
        )

    def analyse(self, unit: AnalysisUnit, context: RuleContext) -> list[Finding]:
        """Flag third-party action references that are not pinned to a full-length hexadecimal commit SHA.

        Scan workflow YAML text; local paths, docker references, and references owned by actions, github or the project's own owner are exempt.

        Args:
            unit: Source file whose raw text is scanned.
            context: Rule execution context, whose project root leads to the file that names the project's own owner.

        Returns:
            One finding per recognized third-party uses reference with a non-SHA ref. Empty for non-workflow paths or when no reference matches.
        """
        if not is_workflow_file(unit.file.display_path):
            return []
        definition = self.definition()
        findings: list[Finding] = []
        own_owner = repository_owner(context.project_root, unit.file.display_path)
        for match in _USES_RE.finditer(unit.source):
            action = _unpinned_action(match.group("spec"))
            if action is None:
                continue
            path, ref = action
            # The project's own owner is no third party. GitHub ignores letter case in owner names.
            if path.split("/", 1)[0].lower() == own_owner:
                continue
            line = source_line(unit.source, match.start("spec"))
            findings.append(
                Finding(
                    rule_id=definition.id,
                    message=(
                        f"GitHub Actions step uses `{path}@{ref}` - a movable tag/branch. "
                        "Pin third-party actions to a full-length commit SHA so a moved "
                        "tag cannot swap the executed code."
                    ),
                    file_path=unit.file.display_path,
                    line=line,
                    severity=definition.default_severity,
                    pillar=definition.pillar,
                    tier=definition.tier,
                    confidence=definition.confidence,
                    remediation=(
                        "Replace the tag/branch with the full 40-character commit SHA it "
                        "currently points at, keeping the version in a trailing comment, "
                        "e.g. `uses: owner/repo@<sha>  # v4.1.0`."
                    ),
                    secondary_pillars=definition.secondary_pillars,
                    metadata={
                        "action": path,
                        "ref": ref,
                        **finding_security_metadata(
                            definition.id,
                            source_label="github-actions-workflow",
                            sink_label="third-party-action",
                        ),
                    },
                ),
            )
        return findings


def _unpinned_action(spec: str) -> tuple[str, str] | None:
    """Return the path and ref for an unpinned third-party action, or None.

    Args:
        spec: Reference text captured from a workflow uses entry.

    Returns:
        Action path and ref for a non-exempt third-party reference without a full SHA pin. A trailing @ yields an empty ref.
        None for exempt, fully pinned or unrecognized references.
    """
    if spec.startswith((".", "/")) or spec.startswith("docker://"):
        return None  # Local or container action - different supply chain.
    if "@" not in spec:
        return None  # A missing @ excludes the reference. An empty ref after @ can still be reported.
    path, _, ref = spec.partition("@")
    if "/" not in path:
        return None  # Not an owner/repo action reference.
    if path.split("/", 1)[0] in _FIRST_PARTY_ORGS:
        return None  # GitHub-owned action - treated as first-party.
    if _SHA_RE.match(ref):
        return None  # Already pinned to a full commit SHA.
    return path, ref
