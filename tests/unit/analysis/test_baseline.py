"""Cover the baseline as users meet it: reviewed debt that survives an edit, and secrets that never do.

The cases here are the family cases: a line-shifted finding stays hidden, a new sibling never inherits a review,
a reviewed count is spent lowest line first, a secret is never eligible, another port's file is refused, and a 0.5
baseline is carried forward into a second file that leaves the original byte-identical.
"""

import ast
import base64
import hashlib
import json
from pathlib import Path

import pytest

from gruffpy.analysis.baseline import (
    BaselineError,
    BaselineStore,
    apply_baseline,
    generate_baseline,
    migrate_baseline,
    require_overwritable_default_path,
)
from gruffpy.analysis.baseline_coverage import BaselineCoverage
from gruffpy.finding.baseline_identity import (
    DeclarationSpan,
    compute_identity_for,
    declaration_position_from_spans,
    declaration_spans,
    finding_identities,
    normalise_measured_values,
)
from gruffpy.finding.confidence import Confidence
from gruffpy.finding.finding import Finding
from gruffpy.finding.pillar import Pillar
from gruffpy.finding.rule_tier import RuleTier
from gruffpy.finding.severity import Severity


@pytest.mark.parametrize(
    ("tool_language", "rule_id", "path", "subject", "expected"),
    [
        ("rs", "docs.missing-readme", "src/widget.rs", "process#1", "aff839f0cf33b11e"),
        ("rs", "docs.missing-readme", "src/widget.rs", "process#2", "4ab8dc0e1ec4b969"),
        ("rs", "docs.missing-readme", "src/widget.rs", "File has no module documentation", "bdb4503a37614a4f"),
        ("ts", "docs.missing-readme", "src/widget.rs", "process#1", "caa4bb2431af313d"),
        ("rs", "docs.missing-readme", "src/gadget.rs", "process#1", "8f717ea2d0f8af15"),
    ],
    ids=[
        "rs-symbol-first-ordinal",
        "rs-symbol-second-ordinal",
        "rs-message-subject",
        "ts-same-inputs-other-language",
        "rs-same-symbol-other-path",
    ],
)
def test_identity_matches_the_family_oracle(tool_language: str, rule_id: str, path: str, subject: str, expected: str) -> None:
    """Compute the family oracle's baseline identity for each recorded input.

    The cases vary the ordinal, a message subject, the tool language and the path.

    Args:
        tool_language: Port language that enters the identity.
        rule_id: Rule identifier hashed into the baseline identity.
        path: Finding path hashed into the baseline identity.
        subject: Symbol with its ordinal, or a message, that the identity names.
        expected: Identity the family oracle records for the case.

    Returns:
        None. Checks the computed identity against the recorded value for the case.
    """
    assert compute_identity_for(tool_language, rule_id, path, subject) == expected


def test_measured_values_never_enter_a_symbol_less_identity() -> None:
    """Replace each measured number, including decimals, grouped thousands and versions, with #, and leave number-free text unchanged.

    Returns:
        None. Checks the normalised text for messages with and without measured values.
    """
    assert normalise_measured_values("File has 1010 lines (limit 1000)") == "File has # lines (limit #)"
    assert normalise_measured_values("12.5% over 1,234 lines in v0.5.2") == "#% over # lines in v#"
    assert normalise_measured_values("File has no module documentation") == "File has no module documentation"


def test_generated_baseline_stores_one_line_free_row_per_identity(tmp_path: Path) -> None:
    """Store one occurrence row for the fixture finding, with its rule, path and ordinal subject and no line number.

    Args:
        tmp_path: Project root that receives gruff-baseline.json.

    Returns:
        None. Writes a baseline and checks the full contents of its single occurrence row.
    """
    generate_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[_finding()])
    payload = json.loads((tmp_path / "gruff-baseline.json").read_text())

    assert payload["occurrences"] == [
        {
            "identity": compute_identity_for("py", "docs.example", "src/example.py", "example#1"),
            "count": 1,
            "ruleId": "docs.example",
            "path": "src/example.py",
            "subject": "example#1",
        }
    ]


def test_a_generated_baseline_names_its_schema_writer_and_sensitive_policy(tmp_path: Path) -> None:
    """Write a baseline with the v4 schema, the py writer and sensitive findings marked ineligible, and report one generated entry.

    Args:
        tmp_path: Project root that receives the generated baseline.

    Returns:
        None. Writes a baseline and checks its metadata and the generation report.
    """
    report = generate_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[_finding()])
    payload = json.loads((tmp_path / "gruff-baseline.json").read_text())

    assert (payload["schemaVersion"], payload["toolLanguage"], payload["sensitive"]["eligible"]) == ("gruff.baseline.v4", "py", False)
    assert (report.total_entries, report.stale_evaluation) == (1, "generated")


def test_a_line_shifted_finding_stays_hidden_and_a_new_sibling_does_not(tmp_path: Path) -> None:
    """Keep a reviewed finding hidden after it moves to another line, while a new sibling symbol stays reported.

    Args:
        tmp_path: Project root holding the baseline generated from one reviewed finding.

    Returns:
        None. Checks that only the new sibling remains visible and that the baseline accounts for both findings.
    """
    generate_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[_finding()])

    moved = _finding(line=300)
    sibling = _finding(symbol="other", line=400)
    result = apply_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[moved, sibling], source="explicit")

    assert result.findings == [sibling]
    assert result.report.unchanged_count == 1
    assert result.report.new_count == 1
    assert result.report.absent_count == 0


def test_renamed_rule_spends_a_review_once_without_optional_labels(tmp_path: Path) -> None:
    """Use the old v3 identity even when a baseline omits the readable rule, path and subject.

    Args:
        tmp_path: Project root for the review file.

    Returns:
        None. One of two occurrences stays new even if both spellings have a saved review.
    """
    previous = _finding(rule_id="security.error-suppression", symbol=None)
    first = _finding(rule_id="security.wide-exception-suppression", symbol=None)
    second = _finding(rule_id=first.rule_id, symbol=None, line=30)
    path = tmp_path / "review.json"
    generate_baseline(project_root=tmp_path, path=path, findings=[previous])
    payload = json.loads(path.read_text())
    old_id = payload["occurrences"][0]["identity"]
    payload["occurrences"] = [{"identity": old_id, "count": 1}]
    for include_current in (False, True):
        if include_current:
            payload["occurrences"][0]["count"] = 2
            payload["occurrences"].append({"identity": compute_identity_for("py", first.rule_id, first.file_path, first.message), "count": 1})
        path.write_text(json.dumps(payload))
        result = apply_baseline(project_root=tmp_path, path=path, findings=[first, second], source="explicit")
        assert result.findings == [second]
        assert result.report.unchanged_count == 1 and result.report.absent_count == 0
        assert json.loads(path.read_text()) == payload


def test_migration_matches_the_old_fingerprint_before_using_a_file_review(tmp_path: Path) -> None:
    """Carry the reviewed declaration forward when a different finding now appears earlier in the file.

    Args:
        tmp_path: Project root for the original and migrated baselines.

    Returns:
        None. Both exact and symbol-only reviews migrate under the current ID and the original stays intact.
    """
    old = _finding(rule_id="security.error-suppression", symbol="close_stream")
    current = "security.wide-exception-suppression"
    rows = [
        {"ruleId": old.rule_id, "file": old.file_path, "fingerprint": old.fingerprint()},
        {"ruleId": old.rule_id, "file": old.file_path, "symbol": "flush_stream"},
    ]
    original = json.dumps({"schemaVersion": "gruff-py.baseline.v1", "findings": rows})
    (tmp_path / "old.json").write_text(original)
    findings = [_finding(rule_id=current, symbol=name, line=line) for name, line in (("open_stream", 1), ("close_stream", 12), ("flush_stream", 20))]
    migrate_baseline(project_root=tmp_path, input_path="old.json", output_path="new.json", findings=findings)
    entries = BaselineStore(tmp_path).read("new.json").entries
    assert sorted((entry.rule_id, entry.subject) for entry in entries) == [(current, "close_stream#1"), (current, "flush_stream#1")]
    assert (tmp_path / "old.json").read_text() == original


def test_an_earlier_same_named_declaration_that_starts_warning_does_not_inherit_the_review(tmp_path: Path) -> None:
    """Keep a stored review on its own declaration when a clean same-named declaration above it starts warning.

    Args:
        tmp_path: Project root holding the baseline file.

    Returns:
        None. Checks the stored ordinal and verifies that the newly reporting declaration remains visible after both declarations move.
    """
    spans_before = {"src/example.py": (DeclarationSpan(start=2, end=2, name="process"), DeclarationSpan(start=3, end=3, name="process"))}
    generate_baseline(
        project_root=tmp_path,
        path="gruff-baseline.json",
        findings=[_finding(symbol="process", line=3)],
        declaration_position=declaration_position_from_spans(spans_before),
    )
    stored = json.loads((tmp_path / "gruff-baseline.json").read_text())["occurrences"]
    assert [row["subject"] for row in stored] == ["process#2"]

    # The simulated edit shifts both declarations and adds a finding to the first without transferring the second's review.
    spans_after = {"src/example.py": (DeclarationSpan(start=1, end=1, name="process"), DeclarationSpan(start=2, end=2, name="process"))}
    earlier = _finding(symbol="process", line=1)
    reviewed = _finding(symbol="process", line=2)
    result = apply_baseline(
        project_root=tmp_path,
        path="gruff-baseline.json",
        findings=[earlier, reviewed],
        source="explicit",
        declaration_position=declaration_position_from_spans(spans_after),
    )

    assert result.findings == [earlier]
    assert result.report.unchanged_count == 1
    assert result.report.new_count == 1


def test_a_second_occurrence_beyond_the_reviewed_count_is_new_and_the_lowest_line_is_spent(tmp_path: Path) -> None:
    """Hide one occurrence for a reviewed count of one, spending it on the lowest line even when the run lists the later one first.

    Args:
        tmp_path: Project root holding the baseline generated from one reviewed finding.

    Returns:
        None. Checks that the review covers the lowest-line occurrence even when it is supplied second.
    """
    generate_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[_finding()])

    later = _finding(line=90)
    earlier = _finding(line=10)
    # The run is supplied out of order, so a port that spent the count in scan order would hide the wrong occurrence.
    result = apply_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[later, earlier], source="explicit")

    assert result.report.unchanged_count == 1
    assert result.report.new_count == 1
    assert [finding.line for finding in result.findings] == [90]


def test_changed_region_priority_spends_review_on_unchanged_occurrence_first(tmp_path: Path) -> None:
    """Spend reviewed baseline credit on an untouched occurrence before a newly inserted earlier occurrence.

    Args:
        tmp_path: Project root holding the baseline generated from one reviewed finding.

    Returns:
        None. Checks that the changed earlier line is reported as new while the untouched later line stays covered.
    """
    generate_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[_finding(symbol=None, line=90)])

    changed_earlier = _finding(symbol=None, line=10)
    untouched_later = _finding(symbol=None, line=90)
    result = apply_baseline(
        project_root=tmp_path,
        path="gruff-baseline.json",
        findings=[changed_earlier, untouched_later],
        source="explicit",
        is_in_changed_region=lambda finding: finding.line == 10,
    )

    assert result.report.unchanged_count == 1
    assert result.report.new_count == 1
    assert [finding.line for finding in result.findings] == [10]


def test_declaration_position_resolver_keeps_top_level_and_method_ordinals_separate() -> None:
    """Prevent a class method from shifting the baseline ordinal of a same-named top-level function.

    Returns:
        None. Checks that adding a same-named class method above a top-level function leaves the function at ordinal 1.
    """
    source = "class Widget:\n    def helper(self):\n        return 1\n\ndef helper():\n    return 2\n"
    resolver = declaration_position_from_spans({"src/example.py": declaration_spans(ast.parse(source))})
    top_level = _finding(symbol="helper", line=5)

    assert resolver.same_named_positions(top_level) == (5,)
    (identity,) = finding_identities([top_level], declaration_position=resolver)
    assert identity is not None
    assert identity.subject == "helper#1"


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("class g:\n    pass\n\ndef total():\n    g = 3\n    return g\n", {5: "g#1"}),
        ("class g:\n    pass\n\ndef g():\n    return 2\n", {1: "g#2", 4: "g#1"}),
        ("class g:\n    pass\n\ndef g():\n    return 2\n", {4: "g#1"}),
        ("class g:\n    pass\n\nclass g:\n    size = 2\n", {4: "g#2"}),
        ("def total():\n    g = 3\n    return g\n\nclass g:\n    pass\n", {2: "g#2", 5: "g#1"}),
    ],
    ids=[
        "variable-beside-a-clean-class",
        "function-after-a-class",
        "function-after-a-clean-class",
        "class-after-a-clean-class",
        "class-after-a-variable",
    ],
)
def test_a_class_ranks_after_the_functions_with_its_name(source: str, expected: dict[int, str]) -> None:
    """Number functions first, then classes, then variables, and leave out a clean class that only a variable shares its name with.
    A clean class still counts beside another class of its name, or its first warning would take that one's review.

    Args:
        source: Module that declares ``g`` more than once.
        expected: Subject of the finding on each line.

    Returns:
        None. Checks the subject of every finding.
    """
    resolver = declaration_position_from_spans({"src/example.py": declaration_spans(ast.parse(source))})
    findings = [_finding(symbol="g", line=line) for line in expected]
    named = finding_identities(findings, declaration_position=resolver)

    assert [identity and identity.subject for identity in named] == list(expected.values())


def test_a_v3_class_review_that_a_variable_pushed_up_is_not_trusted(tmp_path: Path) -> None:
    """Show a warning on a second class even though a v3 review holds its number, because a variable came before the first class then.

    Args:
        tmp_path: Project root holding the v3 baseline.

    Returns:
        None. Checks that the warning stays visible and that neither review counts as resolved.
    """
    source = "def total():\n    amount = 3\n    return amount\n\nclass g:\n    pass\n\nclass g:\n    size = 2\n"
    resolver = declaration_position_from_spans({"src/example.py": declaration_spans(ast.parse(source))})
    before = [_finding(rule_id="naming.short-variable", symbol="g", line=2), _finding(symbol="g", line=5)]
    path = tmp_path / "gruff-baseline.json"
    generate_baseline(project_root=tmp_path, path=path.name, findings=before)
    saved = json.loads(path.read_text()) | {"schemaVersion": "gruff.baseline.v3"}
    assert sorted(row["subject"] for row in saved["occurrences"]) == ["g#1", "g#2"]
    path.write_text(json.dumps(saved))
    second = _finding(symbol="g", line=8)
    applied = apply_baseline(project_root=tmp_path, path=path.name, findings=[second], source="explicit", declaration_position=resolver)

    assert applied.findings == [second]
    assert applied.report.absent_count == 0


def test_a_measured_file_level_finding_survives_the_file_growing(tmp_path: Path) -> None:
    """Keep a symbol-less file-level finding hidden after its measured line count grows.

    Args:
        tmp_path: Project root holding the baseline generated from the file-length finding at 1,010 lines.

    Returns:
        None. Checks that the changed measurement still counts as an unchanged finding and stays hidden.
    """
    reviewed = _finding(symbol=None, message="File has 1010 lines (limit 1000)", line=1)
    generate_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[reviewed])

    grown = _finding(symbol=None, message="File has 1200 lines (limit 1000)", line=1)
    result = apply_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[grown], source="explicit")

    assert result.findings == []
    assert result.report.unchanged_count == 1


def test_symbol_less_occurrences_are_counted_never_collided(tmp_path: Path) -> None:
    """Report one unchanged and one new occurrence, and no collision, for two symbol-less findings whose messages differ only by a number.

    Args:
        tmp_path: Project root holding the baseline generated from the first parameter-count finding.

    Returns:
        None. Checks the unchanged, new and collision counts for the two symbol-less occurrences.
    """
    reviewed = _finding(symbol=None, message="Function has 12 parameters", line=10)
    generate_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[reviewed])

    second = _finding(symbol=None, message="Function has 14 parameters", line=90)
    result = apply_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[reviewed, second], source="explicit")

    assert result.report.collision_count == 0
    assert result.report.unchanged_count == 1
    assert result.report.new_count == 1


def test_a_sensitive_finding_is_never_stored_and_never_hidden(tmp_path: Path) -> None:
    """Store only the count of a sensitive finding, never its row, and keep it reported when the baseline is applied.

    Args:
        tmp_path: Project root that receives the baseline generated from one AWS key finding.

    Returns:
        None. Checks that the sensitive finding is counted without a stored row and remains visible when the baseline is applied.
    """
    secret = _finding(rule_id="sensitive-data.aws-access-key", pillar=Pillar.SENSITIVE_DATA, symbol=None, message="Possible AWS key")
    generate_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[secret])
    payload = json.loads((tmp_path / "gruff-baseline.json").read_text())

    assert payload["occurrences"] == []
    assert payload["sensitive"]["counts"] == {"total": 1, "byRule": {"sensitive-data.aws-access-key": 1}}

    result = apply_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[secret], source="explicit")

    assert result.findings == [secret]
    assert result.report.not_eligible_count == 1
    assert result.report.unchanged_count == 0


def test_a_symbol_carrying_the_ordinal_separator_has_no_identity() -> None:
    """Give no identity to a finding whose symbol already holds the # ordinal separator, while an ordinary finding keeps one.

    Returns:
        None. Checks that the ordinary finding has an identity and the finding with the ordinal separator has none.
    """
    ordinary, separated = finding_identities([_finding(), _finding(symbol="example#2", line=20)])

    # The runner, the hook and SARIF all read this one function, so None here is "no identity" on every surface.
    assert ordinary is not None
    assert separated is None


def test_a_symbol_carrying_the_ordinal_separator_is_never_stored_and_is_not_a_secret(tmp_path: Path) -> None:
    """Leave a separator-carrying symbol out of the stored rows and the sensitive counts, and report it as ineligible rather than hide it.

    Args:
        tmp_path: Project root that receives the baseline generated from an ordinary and a separator-carrying finding.

    Returns:
        None. Checks stored rows, sensitive counts and which finding remains visible after applying the baseline.
    """
    separated = _finding(symbol="example#2", line=20)
    generate_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[_finding(), separated])
    payload = json.loads((tmp_path / "gruff-baseline.json").read_text())

    assert [row["subject"] for row in payload["occurrences"]] == ["example#1"]
    assert payload["sensitive"]["counts"] == {"total": 0, "byRule": {}}

    result = apply_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[_finding(), separated], source="explicit")

    assert result.findings == [separated]
    assert result.report.not_eligible_count == 1
    assert result.report.unchanged_count == 1


def test_an_edited_v3_row_leaves_only_first_declarations_trusted(tmp_path: Path) -> None:
    """Stop matching later declarations once one v3 row has lost its description, because that row could have named a variable.

    Args:
        tmp_path: Project root holding the v3 baseline, first as saved and then with one subject removed.

    Returns:
        None. Checks that only the second same-named declaration comes back, and that no review counts as resolved.
    """
    findings = [_finding(symbol="process", line=10), _finding(symbol="process", line=20), _finding(symbol="other", line=30)]
    path = tmp_path / "gruff-baseline.json"
    generate_baseline(project_root=tmp_path, path=path.name, findings=findings)
    saved = json.loads(path.read_text()) | {"schemaVersion": "gruff.baseline.v3"}
    path.write_text(json.dumps(saved))
    described = apply_baseline(project_root=tmp_path, path=path.name, findings=findings, source="explicit")
    next(row for row in saved["occurrences"] if row["subject"] == "other#1").pop("subject")
    path.write_text(json.dumps(saved))
    edited = apply_baseline(project_root=tmp_path, path=path.name, findings=findings, source="explicit")

    assert described.findings == []
    assert edited.findings == [findings[1]]
    assert edited.report.absent_count == 0


@pytest.mark.parametrize("subject", ["process#" + "9" * 5000, "pro\ud800cess#1"], ids=["too-many-digits", "half-a-character"])
def test_a_damaged_v3_label_is_not_trusted(tmp_path: Path, subject: str) -> None:
    """Keep reading a v3 file whose label was damaged by hand, but trust only first declarations beside it.
    Python cannot read a number that long, and half a character has no bytes to hash.

    Args:
        tmp_path: Project root holding the v3 baseline.
        subject: Damaged label, which version 0.8 stored without reading.

    Returns:
        None. Checks that the second same-named declaration comes back and that no review counts as resolved.
    """
    findings = [_finding(symbol="process", line=10), _finding(symbol="process", line=20), _finding(symbol="other", line=30)]
    path = tmp_path / "gruff-baseline.json"
    generate_baseline(project_root=tmp_path, path=path.name, findings=findings)
    saved = json.loads(path.read_text()) | {"schemaVersion": "gruff.baseline.v3"}
    damaged = next(row for row in saved["occurrences"] if row["subject"] == "other#1")
    damaged["subject"] = subject
    # The long number is only reached when the row still hashes to its identity.
    if subject.isascii():
        damaged["identity"] = compute_identity_for("py", damaged["ruleId"], damaged["path"], subject)
    path.write_text(json.dumps(saved))
    applied = apply_baseline(project_root=tmp_path, path=path.name, findings=findings[:2], source="explicit")

    assert applied.findings == [findings[1]]
    assert applied.report.absent_count == 0


@pytest.mark.parametrize("schema", ["gruff.baseline.v3", "gruff.baseline.v4"])
def test_a_baseline_written_by_another_port_is_refused(tmp_path: Path, schema: str) -> None:
    """Refuse to read or save over a baseline whose writer language is another port's, naming that port.

    Args:
        tmp_path: Project root holding a generated baseline rewritten to claim the ts writer.
        schema: Format the ts writer used, either the shared one or its own newer one.

    Returns:
        None. Checks that both refusals name the writer and a separate filename, offer no migration, and keep the file.
    """
    path = tmp_path / "gruff-baseline.json"
    generate_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[_finding()])
    payload = json.loads(path.read_text())
    payload.update(schemaVersion=schema, toolLanguage="ts")
    path.write_text(json.dumps(payload))
    saved = path.read_bytes()

    with pytest.raises(BaselineError, match="written by gruff-ts.*separate filename") as read:
        apply_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[_finding()], source="explicit")
    with pytest.raises(BaselineError, match="written by gruff-ts.*separate filename") as save:
        require_overwritable_default_path(tmp_path, "gruff-baseline.json", force=False)
    # A save to a typed path skips the check on the default name, so the review check has to refuse it.
    nothing: frozenset[str] = frozenset()
    coverage = BaselineCoverage(tmp_path, "gruff-baseline.json", nothing, nothing, (), nothing, nothing, True, None)
    with pytest.raises(BaselineError, match="written by gruff-ts.*separate filename.*--force"):
        coverage.check(BaselineStore(tmp_path).read("gruff-baseline.json"))

    assert "--migrate-baseline" not in f"{read.value} {save.value}"
    assert path.read_bytes() == saved


def test_a_row_that_could_expire_or_leak_fails_the_file(tmp_path: Path) -> None:
    """Refuse a baseline whose occurrence row carries the forbidden line key.

    Args:
        tmp_path: Project root holding a hand-written v3 baseline with a line number in its only row.

    Returns:
        None. Writes a baseline containing a line key and checks the error that rejects it.
    """
    (tmp_path / "gruff-baseline.json").write_text(
        json.dumps(
            {
                "schemaVersion": "gruff.baseline.v3",
                "toolLanguage": "py",
                "occurrences": [{"identity": "0" * 16, "count": 1, "line": 12}],
            }
        )
    )

    with pytest.raises(BaselineError, match='forbidden key "line"'):
        apply_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[], source="explicit")


def test_a_0_5_baseline_fails_closed_and_names_the_migration_command(tmp_path: Path) -> None:
    """Refuse to apply a 0.5 baseline, naming the --migrate-baseline option.

    Args:
        tmp_path: Project root holding the staged 0.5 baseline.

    Returns:
        None. Checks that applying the legacy file raises an error that names the migration option.
    """
    _write_legacy_input(tmp_path)

    with pytest.raises(BaselineError, match="--migrate-baseline"):
        apply_baseline(project_root=tmp_path, path="legacy.json", findings=[_finding()], source="explicit")


def test_duplicate_v3_identity_fails_before_spending_counts(tmp_path: Path) -> None:
    """Refuse two rows that make conflicting claims about one identity's reviewed count.

    Args:
        tmp_path: Project root holding the ambiguous baseline.

    Returns:
        None. Requires a baseline error instead of accepting either count.
    """
    rows = [{"identity": "0" * 16, "count": count} for count in (1, 2)]
    baseline = tmp_path / "duplicate.json"
    baseline.write_text(json.dumps({"schemaVersion": "gruff.baseline.v3", "toolLanguage": "py", "occurrences": rows}))

    with pytest.raises(BaselineError, match="repeats identity"):
        apply_baseline(project_root=tmp_path, path=baseline, findings=[], source="explicit")


def test_migration_refuses_a_non_object_row_before_writing(tmp_path: Path) -> None:
    """Reject a damaged legacy baseline without creating an incomplete migration.

    Args:
        tmp_path: Project root holding the legacy file and its proposed destination.

    Returns:
        None. Checks the validation error and that migration creates no output.
    """
    legacy = tmp_path / "legacy.json"
    contents = json.loads(_write_legacy_input(tmp_path))
    contents["findings"].append(None)
    legacy.write_text(json.dumps(contents))
    output = tmp_path / "migrated.json"

    with pytest.raises(BaselineError, match="must be a JSON object"):
        migrate_baseline(project_root=tmp_path, input_path=legacy, output_path=output, findings=[_finding()])
    assert not output.exists()


def test_migration_carries_reviews_forward_and_leaves_its_input_byte_identical(tmp_path: Path) -> None:
    """Check that migration reports one entry, writes a v4 file with the recomputed identity in its first row, and leaves the input byte-identical.

    Args:
        tmp_path: Project root holding the 0.5 baseline and receiving migrated.json.

    Returns:
        None. Runs the migration and checks its report, output file and original input bytes.
    """
    legacy_bytes = _write_legacy_input(tmp_path)
    unreviewed = _finding(symbol="unreviewed", line=400)

    report = migrate_baseline(
        project_root=tmp_path,
        input_path="legacy.json",
        output_path="migrated.json",
        findings=[_finding(), unreviewed],
    )
    migrated = json.loads((tmp_path / "migrated.json").read_text())

    assert report.stale_evaluation == "migrated"
    assert report.total_entries == 1
    assert migrated["schemaVersion"] == "gruff.baseline.v4"
    # The 0.5 digest named a line and this one does not, so the migration re-identifies rather than translates.
    assert migrated["occurrences"][0]["identity"] == compute_identity_for("py", "docs.example", "src/example.py", "example#1")
    assert (tmp_path / "legacy.json").read_bytes() == legacy_bytes


def test_migration_refuses_to_write_over_its_own_input(tmp_path: Path) -> None:
    """Refuse a migration whose output is its own input, directly or through a symlink, and leave the input unchanged.

    Args:
        tmp_path: Project root holding the 0.5 baseline and a symlink to it.

    Returns:
        None. Checks refusal through the original path and the symlink, then compares the input bytes.
    """
    legacy_bytes = _write_legacy_input(tmp_path)
    link = tmp_path / "linked.json"
    link.symlink_to(tmp_path / "legacy.json")

    with pytest.raises(BaselineError, match="different file"):
        BaselineStore(tmp_path).migrate("legacy.json", "legacy.json", [_finding()])
    with pytest.raises(BaselineError, match="different file"):
        BaselineStore(tmp_path).migrate("legacy.json", "linked.json", [_finding()])
    assert (tmp_path / "legacy.json").read_bytes() == legacy_bytes


def test_migration_refuses_an_ambiguous_input(tmp_path: Path) -> None:
    """Refuse a legacy input with more than one row container, leaving it unchanged and writing no output.

    Args:
        tmp_path: Project root holding a legacy file with both findings and entries lists.

    Returns:
        None. Checks the ambiguity error, the preserved input bytes and the absence of a migrated file.
    """
    ambiguous = json.dumps({"schemaVersion": "gruff-py.baseline.v1", "findings": [], "entries": []}, indent=4).encode("utf-8")
    (tmp_path / "legacy.json").write_bytes(ambiguous)

    with pytest.raises(BaselineError, match="more than one row container"):
        migrate_baseline(project_root=tmp_path, input_path="legacy.json", output_path="migrated.json", findings=[_finding()])

    assert (tmp_path / "legacy.json").read_bytes() == ambiguous
    # Ambiguity is detected before the migration writes its destination, so no output file is created.
    assert not (tmp_path / "migrated.json").exists()


def test_migration_refuses_a_hard_linked_output(tmp_path: Path) -> None:
    """Refuse a migration whose output is a hard link to its input, and leave the input unchanged.

    Args:
        tmp_path: Project root holding the 0.5 baseline and a hard link to it.

    Returns:
        None. Checks that migration rejects the hard-linked destination and preserves the input bytes.
    """
    legacy_bytes = _write_legacy_input(tmp_path)
    (tmp_path / "hard-link.json").hardlink_to(tmp_path / "legacy.json")

    with pytest.raises(BaselineError, match="different file"):
        BaselineStore(tmp_path).migrate("legacy.json", "hard-link.json", [_finding()])

    assert (tmp_path / "legacy.json").read_bytes() == legacy_bytes


def test_a_baseline_only_ever_removes_reviewed_findings(tmp_path: Path) -> None:
    """Applying a baseline removes the reviewed ordinary finding while retaining fresh and sensitive findings.

    Args:
        tmp_path: Scratch project root the baseline is generated into and applied from.

    Returns:
        None. Checks the surviving findings and verifies how the baseline classifies each of the three inputs.
    """
    reviewed = _finding()
    fresh = _finding(symbol="other", line=400)
    secret = _finding(rule_id="sensitive-data.aws-access-key", pillar=Pillar.SENSITIVE_DATA, symbol=None, message="Possible AWS key")
    generate_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[reviewed, secret])

    result = apply_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[reviewed, fresh, secret], source="explicit")

    assert result.findings == [fresh, secret]
    assert result.report.unchanged_count == 1
    assert result.report.new_count == 1
    assert result.report.not_eligible_count == 1


def test_default_path_protection_keeps_the_retreat_copy(tmp_path: Path) -> None:
    """Allow a missing default path, reject a legacy baseline unless forced, and allow a v3 baseline through the overwrite guard.

    Args:
        tmp_path: Scratch project root whose default baseline path the protection guards.

    Returns:
        None. Checks which destinations pass the overwrite guard and verifies that refusal preserves the legacy file.
    """
    default_path = tmp_path / "gruff-baseline.json"
    legacy_bytes = json.dumps({"schemaVersion": "gruff-py.baseline.v1", "findings": []}).encode("utf-8")

    # A missing default baseline leaves no prior review to preserve.
    require_overwritable_default_path(tmp_path, "gruff-baseline.json", force=False)

    default_path.write_bytes(legacy_bytes)
    with pytest.raises(BaselineError, match="--force"):
        require_overwritable_default_path(tmp_path, "gruff-baseline.json", force=False)
    # The refusal is not a write: the retreat copy is exactly as the user left it.
    assert default_path.read_bytes() == legacy_bytes
    # The destructive case stays available and stays explicit.
    require_overwritable_default_path(tmp_path, "gruff-baseline.json", force=True)

    # Seed a v3 baseline to check that future regeneration needs no force flag.
    generate_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[_finding()])
    require_overwritable_default_path(tmp_path, "gruff-baseline.json", force=False)


def test_a_written_baseline_carries_no_sentinel(tmp_path: Path) -> None:
    """Check that the baseline omits the planted sentinel in raw, prefix, SHA-256 and base64 forms while retaining its count.

    A file a team commits and shares must not leak the secret it was counting, in raw, partial, hashed or encoded form.

    Args:
        tmp_path: Scratch project root the baseline is written into and read back from.

    Returns:
        None. Writes a baseline and checks that it keeps the count without exposing any searched form of the planted value.
    """
    # A synthetic AWS-shaped literal, not a live credential; it exists to be searched for.
    sentinel = "AKIA" + "IOSFODNN7EXAMPLE"
    secret = _finding(
        rule_id="sensitive-data.aws-access-key",
        pillar=Pillar.SENSITIVE_DATA,
        symbol=None,
        message=f"possible AWS access key {sentinel} in a literal",
    )
    generate_baseline(project_root=tmp_path, path="gruff-baseline.json", findings=[secret])
    written = (tmp_path / "gruff-baseline.json").read_text(encoding="utf-8")

    # Every form is checked at once so a failure names each one that leaked rather than the first.
    leaked_forms = [name for name, form in _sentinel_forms(sentinel).items() if form in written]
    assert leaked_forms == [], f"the written baseline carries these forms of the sentinel: {leaked_forms}"
    # What it does carry is a count, which is what makes the secret auditable without naming it.
    assert '"sensitive-data.aws-access-key": 1' in written


def _sentinel_forms(sentinel: str) -> dict[str, str]:
    """Return the secret representations searched for by artifact leak checks.

    Args:
        sentinel: Secret text a test plants.

    Returns:
        The raw text, its first eight characters, its SHA-256 hex digest and its base64 encoding, keyed by form name.
    """
    return {
        "raw": sentinel,
        "partial": sentinel[:8],
        "hashed": hashlib.sha256(sentinel.encode("utf-8")).hexdigest(),
        "encoded": base64.b64encode(sentinel.encode("utf-8")).decode("ascii"),
    }


def _write_legacy_input(tmp_path: Path) -> bytes:
    """Stage the 0.5 baseline a migration reads, and hand back its bytes for the byte-for-byte comparison after.

    Args:
        tmp_path: Project root that receives legacy.json.

    Returns:
        The exact bytes written.
    """
    legacy_bytes = json.dumps(
        {
            "schemaVersion": "gruff-py.baseline.v1",
            "generatedAt": "2026-08-01T00:00:00+00:00",
            "findings": [
                {
                    "fingerprint": "5b1d9c0a3e7f2648",
                    "ruleId": "docs.example",
                    "file": "src/example.py",
                    "line": 12,
                    "symbol": "example",
                    "message": "Example finding.",
                }
            ],
        },
        indent=4,
    ).encode("utf-8")
    (tmp_path / "legacy.json").write_bytes(legacy_bytes)
    return legacy_bytes


def _finding(
    *,
    rule_id: str = "docs.example",
    message: str = "Example finding.",
    symbol: str | None = "example",
    line: int | None = 12,
    pillar: Pillar = Pillar.DOCUMENTATION,
) -> Finding:
    """Build one advisory, high-confidence finding in src/example.py; each test overrides only the fields its case needs.

    Args:
        rule_id: Identifier assigned to the fixture for baseline matching; docs.example by default.
        message: Identity subject after number normalisation for a symbol-less finding. An eligible finding needs a symbol or a message.
        symbol: Declaration name, example by default. None or an empty name uses the normalised message. A name containing # has no identity.
        line: Reported start line, 12 by default. None leaves it unset and supplies line 1 as the fallback position for declaration ranking.
        pillar: Classification used to test baseline eligibility; documentation by default.

    Returns:
        The configured advisory finding.
    """
    return Finding(
        rule_id=rule_id,
        message=message,
        file_path="src/example.py",
        line=line,
        severity=Severity.ADVISORY,
        pillar=pillar,
        tier=RuleTier.V01,
        confidence=Confidence.HIGH,
        symbol=symbol,
    )
