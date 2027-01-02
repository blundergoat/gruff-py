"""Renderers for finished analysis reports."""

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from gruffpy.reporting.finding_display_filter import FindingDisplayFilter
    from gruffpy.reporting.github_annotations_reporter import GithubAnnotationsReporter
    from gruffpy.reporting.hotspot_reporter import HotspotReporter
    from gruffpy.reporting.html_reporter import HtmlReporter
    from gruffpy.reporting.json_reporter import JsonReporter
    from gruffpy.reporting.markdown_reporter import MarkdownReporter
    from gruffpy.reporting.sarif_reporter import SarifReporter
    from gruffpy.reporting.text_reporter import TextReporter
else:
    import importlib

    _EXPORTS = {
        "FindingDisplayFilter": "gruffpy.reporting.finding_display_filter",
        "GithubAnnotationsReporter": "gruffpy.reporting.github_annotations_reporter",
        "HotspotReporter": "gruffpy.reporting.hotspot_reporter",
        "HtmlReporter": "gruffpy.reporting.html_reporter",
        "JsonReporter": "gruffpy.reporting.json_reporter",
        "MarkdownReporter": "gruffpy.reporting.markdown_reporter",
        "SarifReporter": "gruffpy.reporting.sarif_reporter",
        "TextReporter": "gruffpy.reporting.text_reporter",
    }

    def __getattr__(name: str) -> Any:
        """Load only the module that provides the requested export.

        Args:
            name: Package attribute requested by the caller.

        Returns:
            The named object in its defining module.

        Raises:
            AttributeError: The package has no such export.
        """
        module = _EXPORTS.get(name)
        if module is None:
            raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
        return getattr(importlib.import_module(module), name)


__all__ = [
    "FindingDisplayFilter",
    "GithubAnnotationsReporter",
    "HotspotReporter",
    "HtmlReporter",
    "JsonReporter",
    "MarkdownReporter",
    "SarifReporter",
    "TextReporter",
]
