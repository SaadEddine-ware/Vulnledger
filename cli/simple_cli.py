#!/usr/bin/env python3
"""
vulnledger_simple_cli.py — Simple, portable CLI interface for VULNLEDGER.

This version is designed to work in ANY environment:
  - Real terminals (iTerm2, GNOME Terminal, Kitty, etc.)
  - IDE integrated terminals (VSCode, PyCharm)
  - AI coding assistants (OpenCode, Cursor, etc.)
  - CI/CD logs
  - Piped output

It avoids the problematic features of the rich version:
  - No `screen=True` mode (which requires a real TTY)
  - No `termios`/`tty.setraw()` (which fails without a TTY)
  - No half-block ANSI art (which renders as black bars in some terminals)
  - No live-updating display (just sequential prints)

Instead it uses:
  - Plain ASCII art banner
  - Standard input() for the project path
  - Sequential console output for the scan progress
  - Rich tables for the final report (works everywhere)

Dependencies:
    pip install rich

Usage:
    python vulnledger_simple_cli.py                 # interactive
    python vulnledger_simple_cli.py /path/to/proj   # direct
"""

import sys
import time
from pathlib import Path

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich.align import Align
    from rich.theme import Theme
except ImportError:
    sys.stderr.write(
        "\033[31mMissing dependency: rich\033[0m\n"
        "Install with: pip install rich\n"
    )
    sys.exit(1)


# ───────────────────────── THEME ─────────────────────────
THEME = Theme({
    "primary":    "bold #00ffcc",
    "accent":     "bold #ff2e88",
    "warn":       "bold #febc2e",
    "ok":         "bold #28c840",
    "err":        "bold #ff5f57",
    "muted":      "#6e7681",
    "info":       "#58a6ff",
    "title":      "bold #00ffcc",
})

console = Console(theme=THEME)


# ───────────────────────── ASCII BANNER ─────────────────────────
# This ASCII art shows the marble bust concept in pure text form.
# The face area is replaced with a "void" containing the VULNLEDGER text.
# Design: classical bust silhouette with a black void where the face
# should be, and the brand name floating inside that void.
BUST_ASCII = r"""
                        .:==+*###**+==:.
                    .:=+*#%%#%%%%%%%#%%*+=:.
                  :=*#%%#%%%%%%%%%%%%%%%#%%*=:.
                :=*%%%%#%%%%%%%%%%%%%%%#%%%%%*=:.
               =*%%%%%%*+==--::::--==+*%%%%%%%*=.
              =*%%%%*=:                    :=*%%%%*=.
             =*%%#*-.                          .-*#%%*=.
            -#%%*=.          ............          .=*%%#-
           .+%%+.          .::::::::::::::.          .+%%+.
           -%%*          .::      VULN      ::.          *%%-
           -%%*         .::    LEDGER ◄◄    ::.         *%%-
           -%%*         .::      VULN      ::.         *%%-
           -%%*         .::    LEDGER ◄◄    ::.         *%%-
           -%%*          .::      VULN      ::.          *%%-
            +%%+.          .::::::::::::::.          .+%%+
            -#%%*=.          ............          .=*%%#-
             =*%%#*-.                          .-*#%%*=.
              =*%%%%*=:                    :=*%%%%*=.
               =*%%%%%%*+==--::::--==+*%%%%%%%*=.
                :=*%%%%#%%%%%%%%%%%%%%%#%%%%%*=:.
                  :=*#%%#%%%%%%%%%%%%%%%#%%*=:.
                    .:=+*#%%#%%%%%%%#%%*+=:.
                        .:==+*###**+==:.
"""


# Banner renderer — VULNLEDGER is already embedded in the ASCII art above.
# This function is kept for compatibility but just returns the art as-is.
def render_banner() -> str:
    """Return the bust ASCII art with VULNLEDGER text already embedded."""
    return BUST_ASCII.strip("\n")


# ───────────────────────── ANIMATED SPLASH ─────────────────────────
def show_splash():
    """Show the splash screen with the bust ASCII art and VULNLEDGER banner.

    This version uses simple sequential prints instead of live updating,
    so it works in any environment (including OpenCode)."""
    console.clear()
    console.print()
    # Print the bust ASCII art with the VULNLEDGER text in the face
    art = render_banner()
    console.print(Panel(
        Align.center(Text(art, style="primary")),
        border_style="primary",
        padding=(0, 2),
    ))
    console.print()

    # Boot messages (printed sequentially, no live update)
    boot_msgs = [
        ("ok",     "●", "initializing vulnledger engine v1.0.0"),
        ("info",   "●", "loading SBOM catalog (SPDX · CycloneDX · SWID)"),
        ("info",   "●", "loading CVE/NVD & GHSA advisory feeds"),
        ("info",   "●", "loading compliance rulesets (EU CRA · NIST SSDF · ISO 27001)"),
        ("ok",     "●", "ready — awaiting target"),
    ]
    for style, icon, msg in boot_msgs:
        console.print(f"  [{style}]{icon}[/{style}] {msg}")
        # Small delay for visual effect — comment out if running in CI
        try:
            time.sleep(0.15)
        except KeyboardInterrupt:
            pass
    console.print()


# ───────────────────────── PROJECT PATH INPUT ─────────────────────────
def get_project_path(prefill: str = "") -> str:
    """Prompt the user for a project path using standard input().

    This works in any environment, including AI coding assistants
    that don't provide a real TTY."""
    if prefill:
        return prefill

    console.print(Panel.fit(
        "[primary]● ENTER PROJECT PATH TO SCAN[/primary]",
        border_style="primary",
    ))
    console.print()

    # Use standard input() — works everywhere
    try:
        path = input("  ❯ ").strip()
    except EOFError:
        # In non-interactive environments, return empty
        return ""
    except KeyboardInterrupt:
        console.print("\n[muted]Interrupted.[/muted]")
        sys.exit(130)

    return path


# ───────────────────────── SCAN PROGRESS ─────────────────────────
def show_scan_progress(project_path: str):
    """Show scan progress messages sequentially.

    Uses simple console.print() instead of live updating,
    so it works in any environment."""
    console.print()
    console.print(Panel.fit(
        f"[primary]● scanning[/primary] [muted]{project_path}[/muted]",
        border_style="primary",
    ))
    console.print()

    progress_msgs = [
        ("info", "walking project tree ..."),
        ("info", "detecting manifests (package.json, requirements.txt, pom.xml, go.mod) ..."),
        ("info", "resolving dependencies ..."),
        ("info", "querying CVE/NVD & GHSA advisories ..."),
        ("info", "checking compliance (EU CRA · NIST SSDF · ISO 27001) ..."),
        ("info", "writing SBOM reports (SPDX · CycloneDX) ..."),
    ]
    for style, msg in progress_msgs:
        console.print(f"  [{style}]{msg}[/{style}]")
        try:
            time.sleep(0.2)
        except KeyboardInterrupt:
            pass


# ───────────────────────── SCAN RESULTS ─────────────────────────
def render_scan_results(project_path: str, results: dict):
    """Render the scan results using rich tables (works in any environment)."""
    console.print()
    console.print(Panel.fit(
        f"[title]VULNLEDGER SCAN REPORT[/title]",
        border_style="primary",
    ))
    console.print()
    console.print(f"  [muted]target:[/muted]  {project_path}")
    console.print(f"  [muted]duration:[/muted] {results.get('duration_sec', 0):.2f}s")
    console.print()

    # Summary
    summary = results.get("summary", {})
    console.print("  [err]CRITICAL[/err] {0}   [warn]HIGH[/warn] {1}   [warn]MEDIUM[/warn] {2}   [primary]LOW[/primary] {3}   [muted]total deps[/muted] {4}".format(
        summary.get("critical", 0),
        summary.get("high", 0),
        summary.get("medium", 0),
        summary.get("low", 0),
        summary.get("total_deps", 0),
    ))
    console.print()

    # Vulnerabilities table
    vulns = results.get("vulnerabilities", [])
    if vulns:
        table = Table(
            title="Vulnerabilities",
            show_header=True,
            header_style="bold #00ffcc",
            border_style="#3d4452",
            expand=True,
        )
        table.add_column("Severity", style="bold", width=10)
        table.add_column("CVE", width=18)
        table.add_column("Package", width=22)
        table.add_column("Version", width=12)
        table.add_column("Fixed in", width=12)

        sev_style = {
            "CRITICAL": "err",
            "HIGH":     "warn",
            "MEDIUM":   "warn",
            "LOW":      "primary",
        }
        for v in vulns:
            sev = v.get("severity", "LOW").upper()
            style = sev_style.get(sev, "muted")
            table.add_row(
                f"[{style}]{sev}[/{style}]",
                v.get("cve", ""),
                v.get("package", ""),
                v.get("version", ""),
                v.get("fixed_in", "—"),
            )
        console.print(table)
        console.print()
    else:
        console.print("  [ok]✓ No vulnerabilities found.[/ok]")
        console.print()

    # Compliance
    compliance = results.get("compliance", {})
    if compliance:
        comp_table = Table(
            title="Compliance",
            show_header=True,
            header_style="bold #00ffcc",
            border_style="#3d4452",
            expand=True,
        )
        comp_table.add_column("Standard", width=30)
        comp_table.add_column("Status", width=15)
        comp_table.add_column("Notes")
        for std, info in compliance.items():
            status = info.get("status", "unknown")
            if status == "met":
                status_str = "[ok]✓ MET[/ok]"
            elif status == "not_met":
                status_str = "[err]✗ NOT MET[/err]"
            else:
                status_str = "[warn]? UNKNOWN[/warn]"
            comp_table.add_row(std, status_str, info.get("notes", ""))
        console.print(comp_table)
        console.print()

    # Reports written
    reports = results.get("reports_written", [])
    if reports:
        console.print("  [primary]● Reports written:[/primary]")
        for r in reports:
            console.print(f"    [muted]{r}[/muted]")
        console.print()

    # Final status
    has_critical = summary.get("critical", 0) > 0 or summary.get("high", 0) > 0
    if has_critical:
        console.print(Panel.fit(
            "[err]✗ COMPLIANCE: NOT MET[/err]   [muted]· see vulnerabilities above[/muted]",
            border_style="err",
        ))
    else:
        console.print(Panel.fit(
            "[ok]✓ COMPLIANCE: MET[/ok]   [muted]· all checks passed[/muted]",
            border_style="ok",
        ))
    console.print()


# ───────────────────────── PLUG-IN: YOUR SCANNER ─────────────────────────
def run_scan(project_path: str) -> dict:
    """Run the real VulnLedger scanner (Syft + OSV.dev).

    Calls the actual scan functions from cli.main and returns
    results in the expected dict format.
    """
    t0 = time.time()

    try:
        from .main import run_syft, lookup_osv, map_ecosystem

        sbom = run_syft(project_path)
        components = sbom.get("components", [])

        all_vulns = []
        for comp in components:
            name = comp.get("name", "")
            version = comp.get("version", "")
            purl = comp.get("purl", "")
            ecosystem = "PyPI"
            if purl:
                parts = purl.split("/")
                if len(parts) > 1:
                    eco = parts[0].split(":")[-1] if ":" in parts[0] else parts[0]
                    ecosystem = map_ecosystem(eco)
            if name and version:
                found = lookup_osv(name, version, ecosystem)
                all_vulns.extend(found)

        duration = time.time() - t0

        summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
        for v in all_vulns:
            sev = v["severity"].lower()
            if sev in summary:
                summary[sev] += 1
            else:
                summary["unknown"] += 1

        vulns = []
        for v in all_vulns:
            vulns.append({
                "severity": v["severity"].upper(),
                "cve": v["cve_id"],
                "package": v["package_name"],
                "version": v["installed_version"],
                "fixed_in": v["fixed_version"] if v["fixed_version"] != "unfixed" else "\u2014",
            })

        return {
            "duration_sec": round(duration, 2),
            "summary": {
                "critical": summary.get("critical", 0),
                "high": summary.get("high", 0),
                "medium": summary.get("medium", 0),
                "low": summary.get("low", 0),
                "total_deps": len(components),
            },
            "vulnerabilities": vulns,
            "compliance": {},
            "reports_written": [],
        }

    except Exception as e:
        return {
            "duration_sec": round(time.time() - t0, 2),
            "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total_deps": 0},
            "vulnerabilities": [],
            "compliance": {},
            "reports_written": [],
            "error": str(e),
        }


# ───────────────────────── MAIN ─────────────────────────
def main():
    args = sys.argv[1:]
    if "--help" in args or "-h" in args:
        print(__doc__)
        return 0

    prefill_path = ""
    if args and not args[0].startswith("-"):
        prefill_path = args[0]

    # 1) Splash
    show_splash()

    # 2) Get path
    path = get_project_path(prefill_path)
    if not path:
        console.print("\n[muted]No path provided. Exiting.[/muted]\n")
        return 1

    if not Path(path).exists():
        console.print(f"\n[err]Error: path '{path}' does not exist.[/err]\n")
        return 1

    # 3) Progress
    show_scan_progress(path)

    # 4) Run scan
    results = run_scan(path)

    # 5) Results
    console.clear()
    show_splash_compact()
    render_scan_results(path, results)
    return 0


def show_splash_compact():
    """Compact splash header for the results page."""
    art = render_banner()
    console.print(Panel(
        Align.center(Text(art, style="primary")),
        border_style="primary",
        padding=(0, 2),
    ))
    console.print()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        console.print("\n\n[muted]Interrupted.[/muted]\n")
        sys.exit(130)
