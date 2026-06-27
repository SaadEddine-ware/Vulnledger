import sys
import shutil
from rich.console import Console

from .main import scan_project_and_report, BANNER

console = Console()


def paneled_input(title: str, text: str) -> str:
    """Draw a rounded box with the input prompt inside, return user input."""
    w = min(shutil.get_terminal_size().columns, 80)
    iw = w - 4

    # Top border
    console.print(f"╭{'─' * (w - 2)}╮")
    # Title
    console.print(f"│  [bold]{title}[/]{' ' * (iw - len(title))}│")
    # Blank line
    console.print(f"│{' ' * (w - 2)}│")
    # Description
    console.print(f"│  {text:<{iw}}│")
    # Blank line
    console.print(f"│{' ' * (w - 2)}│")
    # Input line (no newline — cursor stays on the $ line)
    prefix = "│  $ "
    sys.stdout.write(prefix)
    sys.stdout.flush()
    try:
        val = sys.stdin.readline()
    except KeyboardInterrupt:
        val = "exit\n"
    val = val.strip()
    rest = w - 2 - len(prefix) - len(val)
    if rest < 1:
        rest = 1
    sys.stdout.write(f"{' ' * rest}│\n")
    sys.stdout.write(f"╰{'─' * (w - 2)}╯\n")
    sys.stdout.flush()
    return val


def interactive_mode():
    while True:
        console.print()
        console.print(BANNER)
        console.print()

        path = paneled_input(
            "Project Path",
            "Enter a project or venv path to scan for vulnerabilities.",
        )

        if path.lower() in ("exit", "quit", "q", ""):
            break

        console.print()
        console.print(f"[yellow]scanning:[/] {path}")
        console.print()

        scan_project_and_report(path)

        console.print()

        choice = paneled_input(
            "What now?",
            "[1] Scan another    [2] Exit  (default)",
        )

        if choice != "1":
            break

        console.print()

    console.print("\n[dim]Goodbye![/]\n")
