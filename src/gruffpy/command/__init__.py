"""Dashboard boundaries used by the CLI entry point."""

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from gruffpy.command.dashboard_page_renderer import DashboardPageRenderer
    from gruffpy.command.dashboard_server import DashboardState, create_dashboard_server
else:
    import importlib

    _EXPORTS = {
        "DashboardPageRenderer": "gruffpy.command.dashboard_page_renderer",
        "DashboardState": "gruffpy.command.dashboard_server",
        "create_dashboard_server": "gruffpy.command.dashboard_server",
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


__all__ = ["DashboardPageRenderer", "DashboardState", "create_dashboard_server"]
