"""Start gruff-py, answering the hook's feature probe before the analyser is imported."""

import atexit
import gc
import os
import sys

_PROBES = (["hook", "--capabilities", "--format", "json"], ["hook", "--capabilities"])


def main() -> None:
    """Answer an exact capability probe or run the full command line.

    Returns:
        None after writing the reply. Click handles exit codes for all other commands.
    """
    # Click handles shell completion before parsing arguments and catches broken pipes on unbuffered writes.
    if sys.argv[1:] in _PROBES and not getattr(sys.stdout, "write_through", False) and not any(key.endswith("_COMPLETE") for key in os.environ):
        import json

        from gruffpy.hook_capabilities import capabilities_payload

        sys.stdout.write(json.dumps(capabilities_payload(), indent=4) + "\n")
        return
    # One-shot scans retain their trees until exit. The dashboard runs many scans.
    if "dashboard" not in sys.argv[1:]:
        gc.disable()
        # Interpreter shutdown collects once more. Frozen objects are left out of that walk.
        atexit.register(gc.freeze)
    from typing import cast

    import click

    from gruffpy.cli import main as cli_main

    cast(click.Group, cli_main)()
