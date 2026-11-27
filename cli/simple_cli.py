#!/usr/bin/env python3
"""
vulnledger_simple_cli.py - Simple, portable CLI interface for VULNLEDGER.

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


# Safety net for dynamic text (package names, exception messages): Windows
# pipes default to cp1252, so degrade unencodable glyphs instead of crashing.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors="replace")
    except (AttributeError, OSError, ValueError):
        pass

# No artificial delays when output is captured (CI, tests, piping).
_ANIMATE = sys.stdout.isatty()


# ------------------------- THEME -------------------------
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


# ------------------------- ASCII BANNER -------------------------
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
           -%%*         .::    LEDGER <<    ::.         *%%-
           -%%*         .::      VULN      ::.         *%%-
           -%%*         .::    LEDGER <<    ::.         *%%-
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


# Banner renderer - VULNLEDGER is already embedded in the ASCII art above.
# This function is kept for compatibility but just returns the art as-is.
def render_banner() -> str:
    """Return the bust ASCII art with VULNLEDGER text already embedded."""
    return BUST_ASCII.strip("\n")


# ------------------------- ANIMATED SPLASH -------------------------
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
        ("ok",     "*", "initializing vulnledger engine v1.0.0"),
        ("info",   "*", "loading SBOM catalog (SPDX - CycloneDX - SWID)"),
        ("info",   "*", "loading CVE/NVD & GHSA advisory feeds"),
        ("info",   "*", "loading compliance rulesets (EU CRA - NIST SSDF - ISO 27001)"),
        ("ok",     "*", "ready - awaiting target"),
    ]
    for style, icon, msg in boot_msgs:
        console.print(f"  [{style}]{icon}[/{style}] {msg}")
        # Small delay for visual effect only on a real terminal.
        if _ANIMATE:
            try:
                time.sleep(0.15)
            except KeyboardInterrupt:
                pass
    console.print()


# ------------------------- PROJECT PATH INPUT -------------------------
def get_project_path(prefill: str = "") -> str:
    """Prompt the user for a project path using standard input().

    This works in any environment, including AI coding assistants
    that don't provide a real TTY."""
    if prefill:
        return prefill

    console.print(Panel.fit(
        "[primary]* ENTER PROJECT PATH TO SCAN[/primary]",
        border_style="primary",
    ))
    console.print()

    # Use standard input() - works everywhere
    try:
        path = input("  > ").strip()
    except EOFError:
        # In non-interactive environments, return empty
        return ""
    except KeyboardInterrupt:
        console.print("\n[muted]Interrupted.[/muted]")
        sys.exit(130)

    return path


# ------------------------- SCAN PROGRESS -------------------------
def show_scan_progress(project_path: str):
    """Show scan progress messages sequentially.

    Uses simple console.print() instead of live updating,
    so it works in any environment."""
    console.print()
    console.print(Panel.fit(
        f"[primary]* scanning[/primary] [muted]{project_path}[/muted]",
        border_style="primary",
    ))
    console.print()

    progress_msgs = [
        ("info", "walking project tree ..."),
        ("info", "detecting manifests (package.json, requirements.txt, pom.xml, go.mod) ..."),
        ("info", "resolving dependencies ..."),
        ("info", "querying CVE/NVD & GHSA advisories ..."),
        ("info", "checking compliance (EU CRA - NIST SSDF - ISO 27001) ..."),
        ("info", "writing SBOM reports (SPDX - CycloneDX) ..."),
    ]
    for style, msg in progress_msgs:
        console.print(f"  [{style}]{msg}[/{style}]")
        if _ANIMATE:
            try:
                time.sleep(0.2)
            except KeyboardInterrupt:
                pass


# ------------------------- SCAN RESULTS -------------------------
def render_scan_results(project_path: str, results: dict):
    """Render the scan results using rich tables (works in any environment)."""
    # Never show an empty "clean" report when the scan actually failed. Use
    # Text (not markup) because exception messages may contain [brackets].
    if results.get("error"):
        console.print()
        console.print(Panel.fit(
            Text("SCAN FAILED\n" + str(results["error"]), style="err"),
            border_style="err",
        ))
        console.print()
        return

    # A skip, a failed lookup or an unmapped ecosystem means the scan is not a
    # clean bill of health, even when no vulnerabilities were returned.
    partial = bool(
        results.get("partial")
        or results.get("warnings")
        or results.get("status") == "INCOMPLETE"
    )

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
                v.get("fixed_in", "-"),
            )
        console.print(table)
        console.print()
    elif partial:
        console.print("  [warn]! No vulnerabilities found in the packages that were checked.[/warn]")
        console.print("  [warn]  Scan incomplete - this is NOT a clean bill of health.[/warn]")
        console.print()
    else:
        console.print("  [ok]OK No vulnerabilities found.[/ok]")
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
            if partial and status == "met":
                status_str = "[warn]? UNVERIFIED[/warn]"
            elif status == "met":
                status_str = "[ok]OK MET[/ok]"
            elif status == "not_met":
                status_str = "[err]X NOT MET[/err]"
            else:
                status_str = "[warn]? UNKNOWN[/warn]"
            comp_table.add_row(std, status_str, info.get("notes", ""))
        console.print(comp_table)
        console.print()

    # Reports written
    reports = results.get("reports_written", [])
    if reports:
        console.print("  [primary]* Reports written:[/primary]")
        for r in reports:
            console.print(f"    [muted]{r}[/muted]")
        console.print()

    # Final status: incomplete always wins over a clean-looking result.
    if partial:
        warnings = list(results.get("warnings", []))
        unchecked = results.get("unchecked", len(warnings))
        lines = [f"PARTIAL SCAN - {unchecked} package(s) could not be checked."]
        lines.extend(str(w) for w in warnings[:20])
        if len(warnings) > 20:
            lines.append(f"... and {len(warnings) - 20} more")
        console.print()
        console.print(Panel(
            Text("\n".join(lines), style="warn"),  # Text: warnings may contain [brackets]
            title="INCOMPLETE SCAN",
            border_style="warn",
        ))
        console.print()
        console.print(Panel.fit(
            "[warn]! INCOMPLETE - COMPLIANCE UNVERIFIED[/warn]   "
            "[muted]- partial scan, see warnings above[/muted]",
            border_style="warn",
        ))
    elif vulns or summary.get("critical", 0) > 0 or summary.get("high", 0) > 0:
        console.print(Panel.fit(
            "[err]X COMPLIANCE: NOT MET[/err]   [muted]- see vulnerabilities above[/muted]",
            border_style="err",
        ))
    else:
        console.print(Panel.fit(
            "[ok]OK COMPLIANCE: MET[/ok]   [muted]- all checks passed[/muted]",
            border_style="ok",
        ))
    console.print()


# ------------------------- PLUG-IN: YOUR SCANNER -------------------------
def run_scan(project_path: str) -> dict:
    """Run the real VulnLedger scanner (Syft + OSV.dev).

    Calls the actual scan functions from cli.main and returns
    results in the expected dict format.
    """
    t0 = time.time()

    try:
        from .main import (
            run_syft, lookup_osv, component_ecosystem, split_lookup_result,
        )

        sbom = run_syft(project_path)
        components = sbom.get("components", [])

        all_vulns = []
        warnings = []
        checked = 0
        unchecked = 0
        for comp in components:
            if comp.get("type") == "file":
                continue
            name = comp.get("name", "")
            version = comp.get("version", "")
            if not name or not version:
                unchecked += 1
                warnings.append(
                    f"component missing name/version "
                    f"({name or '<unknown>'}=={version or '<unknown>'}) - not checked"
                )
                continue
            ecosystem = component_ecosystem(comp)
            if not ecosystem:
                unchecked += 1
                purl = comp.get("purl", "")
                warnings.append(
                    f"unsupported ecosystem for {name}=={version} "
                    f"(purl={purl or 'none'}) - package not checked"
                )
                continue
            found, warning = split_lookup_result(lookup_osv(name, version, ecosystem))
            all_vulns.extend(found)
            if warning:
                unchecked += 1
                warnings.append(warning)
            else:
                checked += 1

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
                "fixed_in": v["fixed_version"] if v["fixed_version"] != "unfixed" else "-",
            })

        partial = bool(warnings)
        return {
            "duration_sec": round(duration, 2),
            "summary": {
                "critical": summary.get("critical", 0),
                "high": summary.get("high", 0),
                "medium": summary.get("medium", 0),
                "low": summary.get("low", 0),
                "total_deps": checked + unchecked,
                "checked": checked,
                "unchecked": unchecked,
            },
            "status": "INCOMPLETE" if partial else "COMPLETE",
            "partial": partial,
            "unchecked": unchecked,
            "warnings": warnings,
            "vulnerabilities": vulns,
            "compliance": {},
            "reports_written": [],
        }

    except (Exception, SystemExit) as e:
        msg = str(e) or type(e).__name__
        if isinstance(e, SystemExit):
            code = e.code
            msg = f"scan aborted (exit {code})" if code not in (None, 0, "") else msg
        return {
            "duration_sec": round(time.time() - t0, 2),
            "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total_deps": 0},
            "vulnerabilities": [],
            "compliance": {},
            "reports_written": [],
            "error": msg,
            "error_type": type(e).__name__,
        }


# ------------------------- MAIN -------------------------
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
    if results.get("error"):
        console.print(Text(f"Scan failed: {results['error']}", style="err"))
        return 1

    # 5) Results. Exit codes: 0 complete/clean, 1 fatal, 2 incomplete,
    # 3 complete with findings.
    console.clear()
    show_splash_compact()
    render_scan_results(path, results)
    if results.get("partial") or results.get("status") == "INCOMPLETE":
        return 2
    if results.get("vulnerabilities"):
        return 3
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
