"""Render one scan as a standalone browser report.

Use `report --format html` to open or share a scan in the browser.
The report explains scoring mode and partial scan context separately so readers can interpret the verdict.
"""

# Inlined styles and scripts make the saved report usable as a single file.
# ruff: noqa: E501 - inline CSS/JS stays self-contained for reports

import html
from pathlib import Path
from urllib.parse import quote

from gruffpy.analysis.report import AnalysisReport
from gruffpy.analysis.run_diagnostic import RunDiagnostic
from gruffpy.analysis.schema import ANALYSIS_SCHEMA_VERSION
from gruffpy.analysis.suppression_summary import suppression_audit_text
from gruffpy.finding.finding import Finding
from gruffpy.scoring.file_score import FileScore
from gruffpy.scoring.pillar_score import PillarScore
from gruffpy.version import TOOL_NAME


class HtmlReporter:
    """Present an analysis report as a portable single-file browser document.

    Use this reporter for archived inspection or interactive finding filters
    without requiring external assets or a running application server.

    Args:
        project_root: Base directory for resolving relative source paths in editor links. An empty value uses the working directory.
        editor_link: Editor link format to use for finding locations, or "none" to omit the link.
        interactive: Include browser controls for filtering findings when true.
    """

    def __init__(
        self,
        project_root: str = "",
        editor_link: str = "none",
        interactive: bool = False,
    ) -> None:
        self.project_root = project_root
        self.editor_link = editor_link
        self.interactive = interactive

    def render(self, report: AnalysisReport) -> str:
        """Render a standalone HTML inspection report with score summaries, diagnostic messages and findings.

        Pillar scores appear in a table; interactive reports add finding filters backed by an inline ES module.

        Args:
            report: Analysis report supplying paths, diagnostics, score summaries and findings.

        Returns:
            Complete single-file HTML document with no external assets.
        """
        score = report.score
        # A missing score shows n/a. A score without a composite shows not evaluated.
        # The text label keeps an unevaluated scan from looking like a perfect score.
        composite = None if score is None else score.composite
        grade = "n/a" if composite is None else composite.letter
        numeric_score = ("n/a" if score is None else "not evaluated") if composite is None else f"{composite.score:.2f} / 100"
        counts = report.finding_counts()
        title = f"gruff-py inspection report - {grade}"
        script = f'<script type="module">{_INTERACTIVE_SCRIPT}</script>\n' if self.interactive else ""

        return (
            "<!DOCTYPE html>\n"
            '<html lang="en">\n'
            "<head>\n"
            '<meta charset="UTF-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1.0">\n'
            f"<title>{_esc(title)}</title>\n"
            f"<style>{self._css(bool(report.diagnostics))}</style>\n"
            "</head>\n"
            "<body>\n"
            '<div class="paper"><span class="corner-tr"></span><span class="corner-bl"></span>'
            f"{self._masthead(report)}"
            f"{self._scan_context(report)}"
            f"{self._diagnostics(report)}"
            f"{self._verdict(grade, numeric_score, counts, report)}"
            f"{self._pillars(report)}"
            f"{self._offenders(report)}"
            f"{self._distribution(report)}"
            f"{self._findings(report)}"
            f"{self._footer(report)}"
            "</div>\n"
            f"{script}"
            "</body>\n"
            "</html>\n"
        )

    def _masthead(self, report: AnalysisReport) -> str:
        """Render the user's requested paths and the report's scoring mode.

        Args:
            report: Analysis result whose paths and optional score seed the header.

        Returns:
            Escaped HTML masthead; without a score, the scoring mode is shown as full-project.
        """
        # With no recorded request paths, the masthead displays the current directory as its default.
        paths = report.requested_paths or (".",)
        scoring_mode = report.score.scope if report.score is not None else "full-project"
        return (
            '<header class="masthead">'
            '<div class="brand"><div class="wordmark">gruff</div>'
            '<div class="tagline">python code quality - inspection report</div></div>'
            '<div class="meta">'
            f"{_meta_row('paths', ', '.join(paths))}"
            f"{_meta_row('scoring mode', scoring_mode)}"
            f"{_meta_row('format', report.format)}"
            f"{_meta_row('fail', report.fail_on)}"
            f'<div class="inspection-id">{_esc(TOOL_NAME + " " + report.tool_version)}</div>'
            "</div></header>"
        )

    def _scan_context(self, report: AnalysisReport) -> str:
        """Render the existing partial-project caveat for browser users.

        Args:
            report: Analysis result; a missing caveat means context is not asserted.

        Returns:
            Escaped scan-context section, or an empty string when no caveat exists.
        """
        # No runner caveat means HTML must not invent a full scan-context claim.
        if report.partial_context_caveat is None:
            return ""
        return (
            '<section class="chart-section scan-context">'
            '<h2 class="section-head">scan context '
            '<span class="aside">project-rule evidence</span></h2>'
            f'<p class="chart-summary">{_esc(report.partial_context_caveat)}</p>'
            "</section>"
        )

    def _diagnostics(self, report: AnalysisReport) -> str:
        """Show run messages and active suppression counts in the browser report.
        This section explains an incomplete scan or a smaller-than-expected findings list.

        Args:
            report: Supplies diagnostic rows in scan order and any active suppression audit.

        Returns:
            Section HTML, or an empty string when the report has neither run messages nor active suppression details.
        """
        audit = suppression_audit_text(report.suppressions)
        # A scan with no run messages or applied suppressions has no diagnostics section to show.
        if not report.diagnostics and not audit:
            return ""
        rows = "".join(_diagnostic_row(diagnostic) for diagnostic in report.diagnostics)
        # Reviewers can see why results were withheld even when the run had no error.
        if audit:
            rows += f'<p class="chart-summary">{_esc(audit)}</p>'
        return (
            '<section class="diagnostics"><h2 class="section-head">diagnostics '
            '<span class="aside">run messages</span></h2>'
            f'<div class="diagnostic-list">{rows}</div></section>'
        )

    def _verdict(
        self,
        grade: str,
        numeric_score: str,
        counts: dict[str, int],
        report: AnalysisReport,
    ) -> str:
        """Render the verdict section that pairs the grade stamp with the headline summary and the total, error, warning and advisory counts.

        Args:
            grade: Composite grade letter shown large in the stamp, or n/a when the report has no composite grade.
            numeric_score: Preformatted score text shown under the grade: the composite score out of 100, n/a when scoring never ran, or not evaluated
                when scoring found nothing to evaluate.
            counts: Severity counts from AnalysisReport.finding_counts, read by the total, error, warning and advisory keys.
            report: Analysis report whose warning and error findings supply the distinct pillar count in the headline summary.

        Returns:
            Verdict section HTML with every text value escaped.
        """
        summary = _verdict_summary(report, counts)
        return (
            '<section class="verdict">'
            '<div class="grade-stamp">'
            f'<div class="grade-letter">{_esc(grade)}</div>'
            f'<div class="grade-score">{_esc(numeric_score)}</div>'
            "</div>"
            '<div class="verdict-body">'
            f'<div class="verdict-headline">Inspection complete.<br><em>{_esc(summary)}</em></div>'
            '<div class="verdict-stats">'
            f"{_stat(str(counts['total']), 'findings', '')}"
            f"{_stat(str(counts['error']), 'errors', 'fail')}"
            f"{_stat(str(counts['warning']), 'warnings', 'warn')}"
            f"{_stat(str(counts['advisory']), 'advisories', 'note')}"
            "</div></div></section>"
        )

    def _pillars(self, report: AnalysisReport) -> str:
        """Render the pillar table: grade, score and per-severity finding counts of each applicable pillar.

        Rows run from most findings to fewest, then by pillar name.

        Args:
            report: Analysis report whose optional score supplies the applicable pillar rows.

        Returns:
            Pillar section HTML; the table holds a single No pillars. row when the report has no score or no applicable pillar.
        """
        rows = _pillar_summary_rows(report)
        body = "".join(_pillar_row(row) for row in rows) if rows else '<tr><td colspan="7">No pillars.</td></tr>'
        return (
            '<section class="pillars"><h2 class="section-head">pillars '
            '<span class="aside">weighted composite</span></h2>'
            '<table class="pillar-list"><thead><tr>'
            '<th scope="col">pillar</th>'
            '<th scope="col" class="num">grade</th>'
            '<th scope="col" class="num">score</th>'
            '<th scope="col" class="num">findings</th>'
            '<th scope="col" class="num">advisory</th>'
            '<th scope="col" class="num">warning</th>'
            '<th scope="col" class="num">error</th>'
            f"</tr></thead><tbody>{body}</tbody></table></section>"
        )

    def _offenders(self, report: AnalysisReport) -> str:
        """Render the top-offender table of files with their worst complexity, length, finding count and grade.

        Each row shows the highest cyclomatic and cognitive complexity and the largest line count from the file's file, function or class length
        findings. Rows keep the order of the score's top_offenders list; this method does not sort them.

        Args:
            report: Analysis report whose optional score supplies the top offenders.

        Returns:
            Offender section HTML; the table holds a single No offenders found. row when the report has no score or the score lists no offenders.
        """
        items = () if report.score is None else report.score.top_offenders
        rows = "".join(self._offender_row(item) for item in items)
        if not rows:
            rows = '<tr><td colspan="6">No offenders found.</td></tr>'
        return (
            '<section class="offenders"><h2 class="section-head">top offenders '
            '<span class="aside">sorted by score</span></h2>'
            '<table class="offender-list"><thead><tr>'
            '<th scope="col">file</th><th scope="col" class="num">cyclo</th>'
            '<th scope="col" class="num">cognit.</th><th scope="col" class="num">LOC</th>'
            '<th scope="col" class="num">findings</th><th scope="col" class="num">grade</th>'
            f"</tr></thead><tbody>{rows}</tbody></table></section>"
        )

    def _distribution(self, report: AnalysisReport) -> str:
        """Render the histogram of cyclomatic-complexity findings, one bar per complexity band.

        The caption counts findings above CC 10. Bar heights are percentages relative to the largest band count, with a divisor of at least 1.
        Heights round to a whole percent with a 4 percent minimum. The 11-15 band uses warn styling, and 16-20 and 21+ use fail styling.

        Args:
            report: Analysis report whose score must supply at least one complexity band.

        Returns:
            Distribution section HTML with the caption, one bar per band and the band labels on the axis.

        Raises:
            TypeError: When the report has no score or its complexity distribution is empty, leaving max() with only the integer 1.
        """
        distribution = {} if report.score is None else report.score.complexity_distribution
        max_count = max(1, *distribution.values())
        bars = []
        axis = []
        for label, count in distribution.items():
            height = max(4, round((count / max_count) * 100))
            class_name = " fail" if label in {"16-20", "21+"} else " warn" if label == "11-15" else ""
            bars.append(f'<div class="bar{class_name}" style="height:{height}%;"><span class="count">{count}</span></div>')
            axis.append(f"<span>{_esc(label)}</span>")
        return (
            '<section class="chart-section"><h2 class="section-head">distribution '
            '<span class="aside">cyclomatic complexity</span></h2>'
            f'<p class="chart-summary">{_esc(_cyclomatic_summary(distribution))}</p>'
            '<div class="chart-card"><div class="title">cyclomatic complexity - flagged functions</div>'
            f'<div class="histogram">{"".join(bars)}</div>'
            f'<div class="histogram-axis">{"".join(axis)}</div></div></section>'
        )

    def _findings(self, report: AnalysisReport) -> str:
        """Render the flagged-findings section listing every report finding in report order, with the filter form added for interactive reports.

        In interactive mode the list also carries the data-findings-list attribute that the inline filter script looks up.

        Args:
            report: Analysis report whose findings are listed.

        Returns:
            Findings section HTML whose heading counts every report finding; the list holds a single No findings. placeholder when the report has
            none.
        """
        filters = self._finding_filters(report) if self.interactive else ""
        attributes = " data-findings-list" if self.interactive else ""
        rows = "".join(self._finding_row(finding) for finding in report.findings)
        if not rows:
            rows = '<div class="empty">No findings.</div>'
        return (
            '<section class="findings">'
            f'<h2 class="section-head">flagged findings <span class="aside">{len(report.findings)} shown</span></h2>'
            f"{filters}"
            f'<div class="findings-list"{attributes}>{rows}</div></section>'
        )

    def _footer(self, report: AnalysisReport) -> str:
        """Render the footer that records the gruff-py version stored in the report and the analysis schema version this build writes.

        Args:
            report: Analysis report supplying the tool version.

        Returns:
            Footer HTML with both version strings escaped.
        """
        return (
            '<footer class="footer">'
            f'<div class="left">gruff-py - v{_esc(report.tool_version)}</div>'
            '<div class="center">strong opinions, opinionated defaults</div>'
            f'<div class="right">schema - {_esc(ANALYSIS_SCHEMA_VERSION)}</div>'
            "</footer>"
        )

    def _offender_row(self, file_score: FileScore) -> str:
        """Render one top-offender table row for a file, linking its path to the configured editor when an editor link is available.

        Args:
            file_score: Per-file score; a missing metric value or a missing grade renders as n/a.

        Returns:
            Table row HTML with the file location, the three metric cells, the finding count and the grade pill.
        """
        grade = "na" if file_score.grade is None else file_score.grade.letter.lower()
        return (
            "<tr>"
            f'<td class="file-path">{self._location_markup(file_score.file_path, None)}</td>'
            f'<td class="num">{_esc(_optional_int(file_score.max_cyclomatic))}</td>'
            f'<td class="num">{_esc(_optional_int(file_score.max_cognitive))}</td>'
            f'<td class="num">{_esc(_optional_int(file_score.max_lines))}</td>'
            f'<td class="num">{file_score.findings}</td>'
            f'<td class="num"><span class="grade-pill {grade}">{_esc("n/a" if file_score.grade is None else file_score.grade.letter)}</span></td>'
            "</tr>"
        )

    def _finding_row(self, finding: Finding) -> str:
        """Render one finding as a block showing its severity, rule ID, message, location and pillar.

        In interactive mode the block also carries data attributes for severity, pillar, file, rule and a search text made of the rule ID and message,
        which the inline filter script reads.

        Args:
            finding: Finding to render; its severity selects the fail, warn or note style class.

        Returns:
            Finding block HTML with every text and attribute value escaped.
        """
        severity_class = {
            "error": "fail",
            "warning": "warn",
            "advisory": "note",
        }[finding.severity.value]
        attributes = ""
        if self.interactive:
            search = f"{finding.rule_id} {finding.message}"
            attributes = (
                f' data-severity="{_escape_attribute(finding.severity.value)}"'
                f' data-pillar="{_escape_attribute(finding.pillar.value)}"'
                f' data-file="{_escape_attribute(finding.file_path)}"'
                f' data-rule="{_escape_attribute(finding.rule_id)}"'
                f' data-search="{_escape_attribute(search)}"'
            )
        return (
            f'<div class="finding"{attributes}>'
            f'<div class="severity {severity_class}">{_esc(finding.severity.value)}</div>'
            '<div class="finding-body">'
            f'<h3 class="rule">{_esc(finding.rule_id)}</h3>'
            f'<div class="msg">{_esc(finding.message)}</div>'
            f'<div class="loc"><code>{self._location_markup(finding.file_path, finding.line)}</code></div>'
            "</div>"
            f'<div class="points"><b>{_esc(finding.pillar.value)}</b></div>'
            "</div>"
        )

    def _location_markup(self, file_path: str, line: int | None) -> str:
        """Render a file location as an editor link when one can be built, otherwise as a focusable span.

        Both forms carry the location text in a data-path attribute.

        Args:
            file_path: Path as stored on the finding or file score; it is shown as given and made absolute only for the editor link.
            line: Line number shown as path:line and passed to the editor link, or None to show and link the file alone.

        Returns:
            Escaped anchor or span HTML whose text is the path or path:line.
        """
        text = file_path if line is None else f"{file_path}:{line}"
        href = self._editor_href(file_path, line)
        location_attribute = f' data-path="{_escape_attribute(text)}"'
        if href is not None:
            return f'<a class="loc-link" href="{_escape_attribute(href)}"{location_attribute}>{_esc(text)}</a>'
        return f'<span class="loc-link" tabindex="0"{location_attribute}>{_esc(text)}</span>'

    def _editor_href(self, file_path: str, line: int | None) -> str | None:
        """Build the editor deep link for a location in the style chosen by the reporter's editor_link setting.

        The vscode style yields vscode://file followed by the URL-quoted absolute path and an optional :line suffix; the phpstorm style yields
        phpstorm://open?file= with the quoted path and an optional &line= parameter.

        Args:
            file_path: Report path; a relative path is joined onto the project root, or the current working directory when no root was given, before
                quoting.
            line: Line to open at, or None to open the file without a line.

        Returns:
            The vscode or phpstorm URL, or None when editor_link is none or any other value, which leaves the location unlinked.
        """
        if self.editor_link == "none":
            return None
        absolute_path = self._absolute_path(file_path)
        if self.editor_link == "vscode":
            suffix = "" if line is None else f":{line}"
            return f"vscode://file{quote(absolute_path)}{suffix}"
        if self.editor_link == "phpstorm":
            suffix = "" if line is None else f"&line={line}"
            return f"phpstorm://open?file={quote(absolute_path)}{suffix}"
        return None

    def _absolute_path(self, file_path: str) -> str:
        """Resolve a report path for editor links against the project root, or the working directory without one.

        Args:
            file_path: Report path; a value starting with / is treated as absolute and returned unchanged.

        Returns:
            The path unchanged when it starts with /, otherwise the root joined with the relative path.
        """
        if file_path.startswith("/"):
            return file_path
        root = self.project_root or str(Path.cwd())
        return str(Path(root) / file_path)

    def _finding_filters(self, report: AnalysisReport) -> str:
        """Render the interactive finding filter form.

        Pillar options include only the report's pillars, sorted by name, with two to six rows visible.
        The inline script updates the count, which initially includes every finding.

        Args:
            report: Analysis report whose findings supply the pillar options and the initial count.

        Returns:
            Filter form HTML placed above the findings list.
        """
        pillars = sorted({finding.pillar.value for finding in report.findings})
        pillar_options = "".join(f'<option value="{_escape_attribute(pillar)}">{_esc(pillar)}</option>' for pillar in pillars)
        pillar_size = max(2, min(6, len(pillars)))
        return (
            '<form class="finding-filters" data-finding-filters aria-label="Filter flagged findings">'
            '<div class="filter-grid">'
            '<label>Severity<select name="severity" multiple size="3">'
            '<option value="error">error</option><option value="warning">warning</option>'
            '<option value="advisory">advisory</option></select></label>'
            f'<label>Pillar<select name="pillar" multiple size="{pillar_size}">{pillar_options}</select></label>'
            '<label>Path<input name="path" type="search" autocomplete="off"></label>'
            '<label>Search<input name="q" type="search" autocomplete="off"></label>'
            "</div>"
            '<fieldset class="filter-group"><legend>Group by</legend>'
            '<label class="radio"><input type="radio" name="group" value="none" checked> none</label>'
            '<label class="radio"><input type="radio" name="group" value="file"> file</label>'
            '<label class="radio"><input type="radio" name="group" value="rule"> rule</label>'
            "</fieldset>"
            '<div class="filter-actions"><button type="button" data-clear-filters>Clear all</button>'
            f'<output class="filter-count" data-filter-count aria-live="polite">{len(report.findings)} of {len(report.findings)} findings shown.</output></div>'
            "</form>"
        )

    def _css(self, include_diagnostics: bool = False) -> str:
        """Assemble the inline stylesheet, appending the diagnostics and filter styles only when the report uses them.

        Args:
            include_diagnostics: True when the report has diagnostics, which appends the diagnostics styles; the filter styles follow the reporter's
                interactive flag instead.

        Returns:
            The base stylesheet text with any optional style blocks appended.
        """
        css = _BASE_CSS
        if include_diagnostics:
            css += _DIAGNOSTICS_CSS
        if self.interactive:
            css += _FILTER_CSS
        return css


def _pillar_summary_rows(report: AnalysisReport) -> list[PillarScore]:
    """Return applicable pillar scores ordered by decreasing finding count, then pillar name.

    Reuse existing score objects without recomputing severity counts or scores.

    Args:
        report: Analysis report supplying the optional ScoreReport.

    Returns:
        Ordered PillarScore entries, or an empty list when there is no score or no applicable pillar.
    """
    if report.score is None:
        return []
    applicable = [pillar for pillar in report.score.pillars if pillar.applicable]
    applicable.sort(key=lambda pillar: (-pillar.findings, pillar.pillar))
    return applicable


def _pillar_row(pillar: PillarScore) -> str:
    """Render one pillar table row with its grade pill, score to two decimals and finding counts by severity.

    Args:
        pillar: Applicable pillar score; a missing grade renders n/a for both grade and score and uses the muted n style class.

    Returns:
        Table row HTML with the pillar name, grade pill, score, total findings and the advisory, warning and error counts.
    """
    grade = pillar.grade.letter if pillar.grade is not None else "n/a"
    grade_class = grade[:1].lower() if pillar.grade is not None else "n"
    score = "n/a" if pillar.grade is None else f"{pillar.grade.score:.2f}"
    return (
        "<tr>"
        f'<td class="file-path">{_esc(pillar.pillar)}</td>'
        f'<td class="num"><span class="grade-pill {grade_class}">{_esc(grade)}</span></td>'
        f'<td class="num">{_esc(score)}</td>'
        f'<td class="num">{pillar.findings}</td>'
        f'<td class="num">{pillar.advisories}</td>'
        f'<td class="num">{pillar.warnings}</td>'
        f'<td class="num">{pillar.errors}</td>'
        "</tr>"
    )


def _meta_row(label: str, value: str) -> str:
    """Render one label and value pair for the masthead metadata block.

    Args:
        label: Caption shown before the value, such as paths or scoring mode.
        value: Text shown after the label.

    Returns:
        Escaped label and value HTML.
    """
    return f'<div><span class="label">{_esc(label)}</span><span class="val">{_esc(value)}</span></div>'


def _stat(number: str, label: str, class_name: str) -> str:
    """Render one counter tile for the statistics row of the verdict section.

    Args:
        number: Count text shown large.
        label: Caption under the number, such as findings or errors.
        class_name: Style class for the number, fail, warn or note, or empty for the neutral total.

    Returns:
        Escaped stat tile HTML.
    """
    return f'<div class="stat"><div class="num {_escape_attribute(class_name)}">{_esc(number)}</div><div class="lbl">{_esc(label)}</div></div>'


def _diagnostic_row(diagnostic: RunDiagnostic) -> str:
    """Render one run diagnostic with its type, message and, when known, its location.

    Args:
        diagnostic: Diagnostic to render. A non-None file_path and line produce file_path:line, even if file_path is empty.
            Otherwise a non-empty file_path takes precedence over path. A None location is omitted and an empty location renders a blank span.

    Returns:
        Diagnostic row HTML with every value escaped.
    """
    location = diagnostic.file_path or diagnostic.path
    if diagnostic.file_path is not None and diagnostic.line is not None:
        location = f"{diagnostic.file_path}:{diagnostic.line}"
    location_html = "" if location is None else f'<span class="diagnostic-location">{_esc(location)}</span>'
    return (
        '<div class="diagnostic">'
        f'<span class="diagnostic-type">{_esc(diagnostic.type)}</span>'
        f'<span class="diagnostic-message">{_esc(diagnostic.message)}</span>'
        f"{location_html}</div>"
    )


def _verdict_summary(report: AnalysisReport, counts: dict[str, int]) -> str:
    """Write the verdict headline sentence counting warning and error findings and the distinct pillars they span, leaving advisories out.

    Args:
        report: Analysis report whose warning and error findings determine the pillar count.
        counts: Severity counts from AnalysisReport.finding_counts; only the warning and error keys are read.

    Returns:
        No warning or error findings flagged. when neither severity occurs, otherwise a sentence of the form N findings at warning or error severity
        across M pillars, with the singular word when a count is one.
    """
    threshold_findings = counts["warning"] + counts["error"]
    if threshold_findings == 0:
        return "No warning or error findings flagged."
    pillars = {finding.pillar.value for finding in report.findings if finding.severity.value in {"warning", "error"}}
    finding_label = "finding" if threshold_findings == 1 else "findings"
    pillar_label = "pillar" if len(pillars) == 1 else "pillars"
    return f"{threshold_findings} {finding_label} at warning or error severity across {len(pillars)} {pillar_label}."


def _cyclomatic_summary(distribution: dict[str, int]) -> str:
    """Write the histogram caption counting cyclomatic-complexity findings above CC 10 and their split across the 11-15, 16-20 and 21+ bands.

    Args:
        distribution: Band counts keyed by band label; a missing band counts as zero.

    Returns:
        One sentence giving the total above CC 10 followed by the per-band counts in parentheses, with singular wording when the total is one.
    """
    moderate = distribution.get("11-15", 0)
    high = distribution.get("16-20", 0)
    severe = distribution.get("21+", 0)
    exceeds = moderate + high + severe
    method_label = "function" if exceeds == 1 else "functions"
    verb = "exceeds" if exceeds == 1 else "exceed"
    return f"{exceeds} {method_label} {verb} CC 10 ({moderate} in 11-15, {high} in 16-20, {severe} at 21+)."


def _optional_int(value: int | None) -> str:
    """Format an optional metric for a table cell, showing n/a when the value is absent.

    Args:
        value: Metric value, or None when the file has no such measurement.

    Returns:
        The decimal string, or n/a for None.
    """
    return "n/a" if value is None else str(value)


def _esc(value: str) -> str:
    """Escape text for HTML element content, including both quote characters.

    Args:
        value: Raw text to place in the document.

    Returns:
        The text with &, <, > and both quote characters escaped.
    """
    return html.escape(value, quote=True)


def _escape_attribute(value: str) -> str:
    """Escape text for a double-quoted HTML attribute value.

    Args:
        value: Raw text such as a path, rule ID or URL.

    Returns:
        The text with &, <, > and both quote characters escaped.
    """
    return html.escape(value, quote=True)


_INTERACTIVE_SCRIPT = r"""
const form=document.querySelector('[data-finding-filters]');
const list=document.querySelector('[data-findings-list]');
if(form&&list){
const severitySelect=form.elements.severity;
const pillarSelect=form.elements.pillar;
const pathInput=form.elements.path;
const queryInput=form.elements.q;
const countOutput=form.querySelector('[data-filter-count]');
const clearButton=form.querySelector('[data-clear-filters]');
const severityOrder=Array.from(severitySelect.options).map(option=>option.value);
const pillarOrder=Array.from(pillarSelect.options).map(option=>option.value);
const groupOrder=['none','file','rule'];
const source=Array.from(list.querySelectorAll('.finding')).map((node,index)=>({index,node:node.cloneNode(true),severity:node.dataset.severity||'',pillar:node.dataset.pillar||'',file:node.dataset.file||'',rule:node.dataset.rule||'',search:(node.dataset.search||'').toLowerCase()}));
function selected(select){return Array.from(select.selectedOptions).map(option=>option.value);}
function setSelected(select,values){const allowed=new Set(values);Array.from(select.options).forEach(option=>{option.selected=allowed.has(option.value);});}
function radio(){const checked=form.querySelector('input[name="group"]:checked');return checked?checked.value:'none';}
function setRadio(value){const target=groupOrder.includes(value)?value:'none';const input=form.querySelector('input[name="group"][value="'+target+'"]');if(input){input.checked=true;}}
function parseList(value,allowed){if(!value){return [];}const allowedSet=new Set(allowed);return value.split(',').map(item=>item.trim()).filter(item=>allowedSet.has(item));}
function readHash(){const params=new URLSearchParams(window.location.hash.replace(/^#/,''));setSelected(severitySelect,parseList(params.get('severity'),severityOrder));setSelected(pillarSelect,parseList(params.get('pillar'),pillarOrder));pathInput.value=params.get('path')||'';queryInput.value=params.get('q')||'';setRadio(params.get('group')||'none');}
function filters(){return{severity:selected(severitySelect),pillar:selected(pillarSelect),path:pathInput.value.trim().toLowerCase(),q:queryInput.value.trim().toLowerCase(),group:radio()};}
function writeHash(){const state=filters();const parts=[];const orderedSeverity=severityOrder.filter(value=>state.severity.includes(value));const orderedPillar=pillarOrder.filter(value=>state.pillar.includes(value));if(orderedSeverity.length){parts.push('severity='+orderedSeverity.map(encodeURIComponent).join(','));}if(orderedPillar.length){parts.push('pillar='+orderedPillar.map(encodeURIComponent).join(','));}if(state.path){parts.push('path='+encodeURIComponent(state.path));}if(state.q){parts.push('q='+encodeURIComponent(state.q));}if(state.group!=='none'){parts.push('group='+encodeURIComponent(state.group));}const next=parts.length?'#'+parts.join('&'):window.location.pathname+window.location.search;history.replaceState(null,'',next);}
function matches(item,state){return(state.severity.length===0||state.severity.includes(item.severity))&&(state.pillar.length===0||state.pillar.includes(item.pillar))&&(state.path===''||item.file.toLowerCase().includes(state.path))&&(state.q===''||item.search.includes(state.q));}
function emptyNode(text){const node=document.createElement('div');node.className='empty';node.textContent=text;return node;}
function groupTitle(value){const node=document.createElement('h3');node.className='finding-group-title';node.textContent=value;return node;}
function render(){const state=filters();const visible=source.filter(item=>matches(item,state));list.replaceChildren();if(visible.length===0){list.append(emptyNode(source.length===0?'No findings.':'No findings match the active filters.'));}else if(state.group==='none'){visible.forEach(item=>list.append(item.node.cloneNode(true)));}else{const groups=new Map();visible.forEach(item=>{const key=state.group==='file'?item.file:item.rule;if(!groups.has(key)){groups.set(key,[]);}groups.get(key).push(item);});groups.forEach((items,key)=>{const section=document.createElement('section');section.className='finding-group';section.append(groupTitle(key));items.forEach(item=>section.append(item.node.cloneNode(true)));list.append(section);});}if(countOutput){countOutput.textContent=visible.length+' of '+source.length+' findings shown.';}}
function update(){writeHash();render();}
form.addEventListener('change',update);
form.addEventListener('input',event=>{if(event.target===pathInput||event.target===queryInput){update();}});
if(clearButton){clearButton.addEventListener('click',()=>{setSelected(severitySelect,[]);setSelected(pillarSelect,[]);pathInput.value='';queryInput.value='';setRadio('none');update();});}
window.addEventListener('hashchange',()=>{readHash();render();});
readHash();
render();
}
"""

_BASE_CSS = r"""
:root{--ink:#0d0c0a;--ink-2:#161412;--ink-3:#1f1c19;--paper:#f3e9d2;--paper-dim:#b5ab94;--paper-mute:#7d735f;--rule:#2a2622;--forge:#e85d04;--grade-a:#7fa15a;--grade-b:#b8b450;--grade-c:#d08c36;--grade-d:#c2552b;--grade-f:#8b2828;--advisory:#b5ab94;--serif:Georgia,'Iowan Old Style',serif;--mono:'JetBrains Mono','IBM Plex Mono',ui-monospace,monospace}*{box-sizing:border-box;margin:0;padding:0}html{background:var(--ink);scrollbar-gutter:stable}body{font-family:var(--mono);color:var(--paper);background:var(--ink);min-height:100vh;line-height:1.5;font-size:14px;padding:48px 32px}.paper{max-width:1180px;margin:0 auto 24px;background:var(--ink-2);border:1px solid var(--rule);position:relative;padding:56px 64px 48px;scrollbar-gutter:stable}.corner-tr,.corner-bl,.paper:before,.paper:after{content:'';position:absolute;width:22px;height:22px;border:1px solid var(--forge)}.paper:before{top:12px;left:12px;border-right:0;border-bottom:0}.paper:after{bottom:12px;right:12px;border-left:0;border-top:0}.corner-tr{top:12px;right:12px;border-left:0;border-bottom:0}.corner-bl{bottom:12px;left:12px;border-right:0;border-top:0}.masthead{display:grid;grid-template-columns:1fr auto;gap:32px;padding-bottom:28px;border-bottom:1px solid var(--rule);align-items:end}.wordmark{font-family:var(--serif);font-weight:900;font-size:96px;line-height:.85;color:var(--paper);font-style:italic}.wordmark:after{content:'-py';color:var(--forge);font-style:normal;font-size:.45em;margin-left:.15em;vertical-align:super}.tagline{margin-top:12px;font-size:11px;letter-spacing:.24em;color:var(--paper-mute);text-transform:uppercase}.meta{text-align:right;font-size:11px;color:var(--paper-dim);line-height:1.9}.label{color:var(--paper-mute);text-transform:uppercase;letter-spacing:.16em;margin-right:8px}.val{color:var(--paper)}.inspection-id{margin-top:10px;color:var(--forge);font-weight:700;font-size:12px;letter-spacing:.1em}.section-head{font-size:11px;letter-spacing:.32em;color:var(--paper-mute);text-transform:uppercase;padding-bottom:16px;margin-bottom:20px;border-bottom:1px solid var(--rule);display:flex;justify-content:space-between;align-items:baseline;font-family:var(--mono);font-weight:500;line-height:1.5}.section-head:before{content:'#';margin-right:10px;color:var(--forge);font-family:var(--serif);font-size:14px;font-style:italic}.aside{color:var(--paper-mute);font-size:10px;letter-spacing:.24em}.verdict{display:grid;grid-template-columns:auto 1fr;gap:56px;padding:48px 0;border-bottom:1px solid var(--rule);align-items:center}.grade-stamp{width:220px;height:220px;border:3px solid var(--grade-b);color:var(--grade-b);display:flex;flex-direction:column;align-items:center;justify-content:center;transform:rotate(-4deg)}.grade-letter{font-family:var(--serif);font-style:italic;font-weight:900;font-size:112px;line-height:1}.grade-score{font-size:13px;letter-spacing:.1em}.verdict-body{display:flex;flex-direction:column;gap:18px}.verdict-headline{font-family:var(--serif);font-style:italic;font-weight:600;font-size:38px;line-height:1.15}.verdict-headline em{color:var(--forge)}.verdict-stats{display:grid;grid-template-columns:repeat(4,1fr);border-top:1px solid var(--rule);padding-top:20px}.stat{border-right:1px solid var(--rule);padding:0 18px}.stat:first-child{padding-left:0}.stat:last-child{border-right:0}.verdict-stats .num{font-family:var(--serif);font-weight:800;font-size:32px;line-height:1}.verdict-stats .num.warn{color:var(--grade-c)}.verdict-stats .num.fail{color:var(--grade-f)}.verdict-stats .num.note{color:var(--advisory)}.lbl{font-size:10px;text-transform:uppercase;letter-spacing:.2em;color:var(--paper-mute);margin-top:8px}.pillars,.offenders,.chart-section{padding:48px 0;border-bottom:1px solid var(--rule)}.grade-pill.a{color:var(--grade-a)}.grade-pill.b{color:var(--grade-b)}.grade-pill.c{color:var(--grade-c)}.grade-pill.d{color:var(--grade-d)}.grade-pill.f{color:var(--grade-f)}.grade-pill.n{color:var(--paper-mute)}table{width:100%;border-collapse:collapse;font-size:13px;table-layout:auto;font-family:var(--mono)}th{text-align:left;font-size:10px;text-transform:uppercase;letter-spacing:.12em;color:var(--paper-mute);font-weight:500;padding:12px 14px 12px 0;border-bottom:1px solid var(--rule)}th:last-child,td:last-child{padding-right:0}th.num,td.num{text-align:right;padding-left:18px}td{padding:14px 14px 14px 0;border-bottom:1px solid var(--ink-3);color:var(--paper-dim);font-size:13px;font-family:var(--mono);font-weight:500;line-height:1.4}td.num{color:var(--paper);font-variant-numeric:tabular-nums}.file-path{color:var(--paper);font-weight:500}.grade-pill{display:inline-block;font-family:var(--serif);font-style:italic;font-weight:800;font-size:18px;line-height:1;padding:4px 10px;border:1.5px solid currentColor;min-width:36px;text-align:center}.chart-summary{color:var(--paper-dim);font-size:12px;margin:-6px 0 18px}.chart-card{border:1px solid var(--rule);padding:24px;background:var(--ink-3)}.title{font-size:10px;text-transform:uppercase;letter-spacing:.2em;color:var(--paper-mute);margin-bottom:24px}.histogram{display:flex;align-items:flex-end;gap:6px;height:180px;padding-bottom:20px;border-bottom:1px solid var(--rule)}.bar{flex:1;background:var(--forge);position:relative;min-height:4px}.bar.warn{background:var(--grade-c)}.bar.fail{background:var(--grade-f)}.bar .count{position:absolute;top:-22px;left:50%;transform:translateX(-50%);font-size:11px}.histogram-axis{display:flex;gap:6px;margin-top:8px;font-size:10px;color:var(--paper-mute)}.histogram-axis span{flex:1;text-align:center}.findings{padding:48px 0}.finding{display:grid;grid-template-columns:auto 1fr auto;gap:24px;padding:18px 0;border-bottom:1px solid var(--ink-3);align-items:start}.severity{font-size:9px;text-transform:uppercase;letter-spacing:.24em;padding:4px 10px;border:1px solid currentColor;margin-top:2px;min-width:76px;text-align:center}.severity.fail{color:var(--grade-f)}.severity.warn{color:var(--grade-c)}.severity.note{color:var(--paper-mute)}.rule{font-size:10px;color:var(--forge);text-transform:uppercase;letter-spacing:.16em;margin-bottom:6px;font-family:var(--mono);font-weight:700;line-height:1.5}.msg{font-family:var(--serif);font-weight:500;font-size:17px;color:var(--paper);line-height:1.4}.loc{font-size:11px;color:var(--paper-mute);margin-top:8px}.loc code{color:var(--paper-dim);background:var(--ink-3);padding:1px 6px;border:1px solid var(--rule)}.loc-link{color:inherit;text-decoration:none}.loc-link[href]{text-decoration:underline;text-decoration-color:var(--rule);text-underline-offset:3px}.loc-link:focus-visible{outline:2px solid var(--forge);outline-offset:3px}.points{font-size:10px;color:var(--paper-mute);text-align:right;letter-spacing:.1em;min-width:96px;padding-left:12px}.empty{color:var(--paper-dim);font-size:12px}.footer{margin-top:48px;padding-top:24px;border-top:1px solid var(--rule);display:grid;grid-template-columns:1fr auto 1fr;gap:24px;align-items:center;font-size:10px;color:var(--paper-mute);letter-spacing:.12em;text-transform:uppercase}.center{font-family:var(--serif);font-style:italic;font-size:13px;color:var(--paper-dim);text-transform:none;letter-spacing:0}.right{text-align:right}@media(max-width:900px){body{padding:16px}.paper{padding:28px 20px}.wordmark{font-size:64px}.masthead,.verdict{grid-template-columns:1fr}.meta{text-align:left}.grade-stamp{margin:0 auto}.verdict-stats{grid-template-columns:repeat(2,1fr);gap:16px}.stat{border-right:0;padding:0}.verdict-headline{font-size:28px}}@media(max-width:560px){.finding{grid-template-columns:1fr}.points{text-align:left;padding-left:0}.footer{grid-template-columns:1fr}.right{text-align:left}}
"""

_DIAGNOSTICS_CSS = r"""
.diagnostics{padding:28px 0 0}.diagnostic-list{display:grid;gap:10px}.diagnostic{display:grid;grid-template-columns:auto 1fr;gap:10px 14px;border:1px solid var(--rule);background:var(--ink-3);padding:12px 14px;color:var(--paper-dim);font-size:12px}.diagnostic-type{text-transform:uppercase;letter-spacing:.14em;color:var(--forge);font-size:10px}.diagnostic-location{grid-column:2;color:var(--paper-mute);font-size:11px}
"""

_FILTER_CSS = r"""
.finding-filters{border:1px solid var(--rule);background:var(--ink-3);padding:18px;margin:0 0 22px;display:grid;gap:16px}.filter-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}.finding-filters label,.filter-group legend{display:flex;flex-direction:column;gap:7px;color:var(--paper-mute);font-size:10px;text-transform:uppercase;letter-spacing:.14em}.finding-filters input,.finding-filters select{width:100%;border:1px solid var(--rule);background:var(--ink);color:var(--paper);padding:8px 10px;font:12px var(--mono)}.finding-filters select{min-height:96px}.finding-filters input:focus-visible,.finding-filters select:focus-visible,.finding-filters button:focus-visible{outline:2px solid var(--forge);outline-offset:3px}.filter-group{border:0;display:flex;align-items:center;gap:14px;flex-wrap:wrap}.filter-group legend{margin-right:4px}.filter-group .radio{flex-direction:row;align-items:center;text-transform:none;letter-spacing:0;font-size:12px;color:var(--paper-dim)}.filter-group input{width:auto}.filter-actions{display:flex;justify-content:space-between;align-items:center;gap:16px}.filter-actions button{border:1px solid var(--forge);background:var(--forge);color:var(--ink);padding:9px 12px;font:700 12px var(--mono);cursor:pointer}.filter-count{color:var(--paper-dim);font-size:12px}.finding-group{border-top:1px solid var(--rule);padding-top:10px}.finding-group-title{font:700 11px var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--paper-dim);margin:12px 0 2px}@media(max-width:900px){.filter-grid{grid-template-columns:1fr 1fr}.filter-actions{align-items:flex-start;flex-direction:column}}@media(max-width:560px){.filter-grid{grid-template-columns:1fr}}
"""
