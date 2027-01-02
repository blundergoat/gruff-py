"""Start the gruff-py CLI for users running the package as a module.

Use this entry point for ``python -m gruffpy`` instead of the installed executable.
It hands the request to the same Click command tree, output, and exit handling.
"""

from gruffpy.entry import main

main()
