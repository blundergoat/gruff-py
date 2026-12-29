"""Render the terminal menu a user sees before choosing a gruff command.

Use this module for the root help journey, including global options and available commands.
It applies the user's colour preference while preserving stable help text and alignment.
"""

import click

from gruffpy.cli_state import state as _state
from gruffpy.version import TOOL_NAME, VERSION


def root_menu(ctx: click.Context) -> str:
    """Render the help screen shown when a user runs gruff-py without a subcommand.

    Use at root dispatch; it joins identity, options, and commands using the selected colour mode.

    Args:
        ctx: Current Click context (carries CLI state and ANSI setting).

    Returns:
        Multi-line help screen ending with one newline.
    """
    return "\n".join(
        [
            *_root_menu_header(ctx),
            *_root_menu_options(ctx),
            *_root_menu_commands(ctx),
            "",
        ]
    )


def _root_menu_header(ctx: click.Context) -> list[str]:
    """Build the tool identity and usage lines at the top of root help.

    Use before options so a CLI user can confirm the version and invocation shape.

    Args:
        ctx: Context whose effective colour preference styles the version and usage heading.

    Returns:
        Tool identity, usage heading and invocation hint, with blank section separators.
    """
    return [
        f"{TOOL_NAME} {_style(VERSION, 'green', ctx)}",
        "",
        _section("Usage:", ctx),
        "  command [options] [arguments]",
        "",
    ]


def _root_menu_options(ctx: click.Context) -> list[str]:
    """Build the global option rows shown in root help.

    Use after the menu header so users can see terminal controls that apply to every command.

    Args:
        ctx: Context whose effective colour preference styles option names and headings.

    Returns:
        The global-options heading and aligned help rows, followed by a blank separator.
    """
    return [
        _section("Options:", ctx),
        _option_line(
            "-h, --help",
            f"Display help for the given command. When no command is given display help for the {_style('list', 'green', ctx)} command",
            ctx,
        ),
        _option_line("    --silent", "Do not output any message", ctx),
        _option_line(
            "-q, --quiet",
            "Only errors are displayed. All other output is suppressed",
            ctx,
        ),
        _option_line("-V, --version", "Display this application version", ctx),
        _option_line("    --ansi|--no-ansi", "Force (or disable --no-ansi) ANSI output", ctx),
        _option_line("-n, --no-interaction", "Do not ask any interactive question", ctx),
        _option_line(
            "-v|vv|vvv, --verbose",
            "Increase the verbosity of messages: 1 for normal output, 2 for more verbose output and 3 for debug",
            ctx,
        ),
        "",
    ]


def _root_menu_commands(ctx: click.Context) -> list[str]:
    """Build the command list a user can choose from root help.

    Use after global options so users can choose a command.

    Args:
        ctx: Context whose effective colour preference styles command names and the heading.

    Returns:
        The available-commands heading and the fixed command/help rows in menu order.
    """
    return [
        _section("Available commands:", ctx),
        _command_line("analyse", "Run gruff-py analysis.", ctx),
        _command_line("check-ignore", "Report whether gruff would ignore each path, and why.", ctx),
        _command_line("completion", "Dump the shell completion script", ctx),
        _command_line("dashboard", "Serve the local gruff-py dashboard.", ctx),
        _command_line("help", "Display help for a command", ctx),
        _command_line("hook", "Run gruff-py analysis for an agent hook.", ctx),
        _command_line("init", "Write a compact .gruff-py.yaml that inherits rule defaults.", ctx),
        _command_line("list", "List commands", ctx),
        _command_line("list-rules", "List gruff-py rule metadata.", ctx),
        _command_line("migrate-config", "Rewrite legacy config keys to the current schema.", ctx),
        _command_line("report", "Render a gruff-py report to stdout or a file.", ctx),
        _command_line(
            "summary",
            "Print a compact digest of a scan: per-pillar finding counts, top rules, and top "
            "file offenders. Runs the analyser once and renders only the summary; no "
            "per-finding spam.",
            ctx,
        ),
    ]


def _section(label: str, ctx: click.Context) -> str:
    """Style a root-help section label using the user's colour choice.

    Use when joining menu sections.

    Args:
        label: Heading text to colour yellow; no punctuation is added.
        ctx: Context used to resolve whether colour is explicitly disabled.

    Returns:
        The heading unchanged when colour is disabled, otherwise Click-styled heading text.
    """
    return _style(label, "yellow", ctx)


def _option_line(label: str, description: str, ctx: click.Context) -> str:
    """Align one global option with the explanation shown beside it.

    Use while building root help; empty labels still reserve the normal option column.

    Args:
        label: Option spelling used to size the 22-character label column before styling.
        description: Help text placed after the label column.
        ctx: Context used to resolve the label's colour preference.

    Returns:
        One indented help row, with padding based on the unstyled label length.
    """
    return f"  {_style(label, 'green', ctx)}{' ' * (22 - len(label))}{description}"


def _command_line(name: str, description: str, ctx: click.Context) -> str:
    """Align one command name with the action a CLI user can take.

    Use while building the command list; empty names still preserve the display gutter.

    Args:
        name: Command spelling used to size the 16-character name column before styling.
        description: Action description displayed after the name column.
        ctx: Context used to resolve the command name's colour preference.

    Returns:
        One indented command row, with padding based on the unstyled name length.
    """
    # Pad past the longest command name ("migrate-config", 14) so every description
    # keeps a column gutter; a width equal to the name length renders them flush.
    return f"  {_style(name, 'green', ctx)}{' ' * (16 - len(name))}{description}"


def _style(text: str, color: str, ctx: click.Context) -> str:
    """Apply terminal colour only when the user's effective setting permits it.

    Use for help labels and names; explicit colour suppression returns the original text.

    Args:
        text: Help content to style without changing its visible wording.
        color: Foreground colour name passed to Click when styling is permitted.
        ctx: Context whose local, shared or inherited colour choice controls styling.

    Returns:
        Original text when colour is explicitly disabled, otherwise text with Click's style sequences.
    """
    # Disabled ANSI means the user receives plain text suitable for redirected or colourless output.
    if should_use_color(ctx) is False:
        return text
    return click.style(text, fg=color)


def should_use_color(ctx: click.Context) -> bool | None:
    """Resolve the colour choice that applies to the current help output.

    Use before styling. A command flag takes precedence over shared state, which takes precedence over the Click context's colour setting.
    None means the user made no choice and Click decides from the output environment.

    Args:
        ctx: Context supplying command parameters, inherited CLI state and Click's fallback colour setting.

    Returns:
        True to force colour on, False to force it off, or None to defer to Click.
    """
    parameters = getattr(ctx, "params", {})
    # A command-local ANSI choice is the most specific preference the user supplied.
    if "ansi" in parameters:
        value = parameters["ansi"]
        # An unset or non-boolean option leaves the colour choice to shared state or the Click context.
        if isinstance(value, bool):
            return value
    state = _state(ctx)
    # Root-level ANSI state applies when this command did not carry its own flag value.
    if state.should_use_ansi is not None:
        return state.should_use_ansi
    return ctx.color
