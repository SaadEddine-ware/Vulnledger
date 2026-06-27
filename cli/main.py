import click
import json
import sys
import subprocess
import os
import httpx
from pathlib import Path
from datetime import datetime, timezone
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.panel import Panel
from rich import box
from rich.text import Text

console = Console()

BANNER = """[bold red]▄   ▄[/]  [bold]VulnLedger[/] [dim]v0.2.0[/]
[bold red]▀█▄▄█▀[/]  [dim]SBOM Generator & Vulnerability Scanner[/]
"""


def print_banner():
    console.print(BANNER)


def run_syft(target_path: str) -> dict:
    try:
        result = subprocess.run(
            ["syft", target_path, "-o", "cyclonedx-json"],
            capture_output=True, text=True, timeout=120,
        )
        if result.returncode != 0:
            console.print(f"[red]Syft error:[/] {result.stderr[:500]}", style="bold red")
            sys.exit(1)
        return json.loads(result.stdout)
    except subprocess.TimeoutExpired:
        console.print("[red]Scan timed out[/] (over 2 minutes)", style="bold red")
        sys.exit(1)
    except FileNotFoundError:
        console.print("[red]syft not found[/]", style="bold red")
        console.print("Install it with:")
        console.print("  curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin")
        sys.exit(1)
    except json.JSONDecodeError as e:
        console.print(f"[red]Failed to parse Syft output:[/] {e}", style="bold red")
        sys.exit(1)


def lookup_osv(package_name: str, version: str, ecosystem: str = "PyPI") -> list:
    try:
        resp = httpx.post(
            "https://api.osv.dev/v1/query",
            json={"package": {"name": package_name, "ecosystem": ecosystem}, "version": version},
            timeout=15,
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
        vulns = []
        for v in data.get("vulns", []):
            severity = v.get("database_specific", {}).get("severity", "UNKNOWN")
            cve_id = v.get("id", "UNKNOWN")
            aliases = v.get("aliases", [])
            display_id = aliases[0] if aliases else cve_id
            vulns.append({
                "cve_id": display_id,
                "severity": severity,
                "package_name": package_name,
                "installed_version": version,
                "fixed_version": extract_fix_version(v),
                "description": v.get("summary", "")[:300],
                "url": f"https://nvd.nist.gov/vuln/detail/{display_id}" if display_id.startswith("CVE") else "",
            })
        return vulns
    except Exception:
        return []


def extract_fix_version(vuln: dict) -> str:
    for event in vuln.get("events", []):
        if "fixed" in event:
            return event["fixed"]
    return "unfixed"


def map_ecosystem(syft_type: str) -> str:
    mapping = {
        "python": "PyPI", "npm": "npm", "gem": "RubyGems",
        "go-module": "Go", "java-archive": "Maven", "nuget": "NuGet",
        "rust-crate": "crates.io", "deb": "Debian", "rpm": "Red Hat",
        "apk": "Alpine",
    }
    for key, val in mapping.items():
        if key in syft_type.lower():
            return val
    return "PyPI"


def severity_style(severity: str):
    styles = {
        "CRITICAL": "bold white on red",
        "HIGH": "bold white on #f57c00",
        "MEDIUM": "black on #fbc02d",
        "LOW": "white on #388e3c",
        "UNKNOWN": "white on #9e9e9e",
    }
    return styles.get(severity.upper(), "white on #9e9e9e")


def show_vuln_table(vulns: list):
    if not vulns:
        return
    table = Table(box=box.SIMPLE, header_style="bold", border_style="dim")
    table.add_column("CVE", style="cyan", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Package", style="white")
    table.add_column("Installed", style="dim")
    table.add_column("Fixed In", style="green")
    for v in vulns[:50]:
        sev_text = Text(v["severity"].upper(), style=severity_style(v["severity"]))
        fixed = v["fixed_version"] if v["fixed_version"] != "unfixed" else "[dim]No fix[/]"
        table.add_row(v["cve_id"], sev_text, v["package_name"], v["installed_version"], fixed)
    console.print(table)
    if len(vulns) > 50:
        console.print(f"[dim]... and {len(vulns) - 50} more vulnerabilities[/]")


def show_summary_table(summary: dict):
    table = Table(box=box.SIMPLE, header_style="bold", border_style="dim")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Count", justify="right")
    labels = [
        ("CRITICAL", "bold white on red"),
        ("HIGH", "bold white on #f57c00"),
        ("MEDIUM", "black on #fbc02d"),
        ("LOW", "white on #388e3c"),
        ("UNKNOWN", "white on #9e9e9e"),
    ]
    for label, style in labels:
        sev_key = label.lower()
        count = summary.get(sev_key, 0)
        text_label = Text(label, style=style)
        count_str = Text(str(count), style=style if count > 0 else "dim")
        table.add_row(text_label, count_str)
    total = sum(summary.values())
    table.add_row(Text("TOTAL", style="bold"), Text(str(total), style="bold"))
    console.print(table)


def show_upsell():
    console.print()
    console.print(Panel.fit(
        "[bold]Want team features & compliance PDFs?[/]\n"
        "[cyan]\u2192 https://vulnledger.dev/pricing[/]  [dim]from $19/mo[/]",
        border_style="dim",
    ))


def scan_project_and_report(target_path: str, sbom_only: bool = False):
    target_path = str(Path(target_path).resolve())
    if not os.path.exists(target_path):
        console.print(f"[red]Path does not exist:[/] {target_path}")
        return

    with Progress(
        SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console,
    ) as progress:
        task = progress.add_task("[yellow]Generating SBOM...[/]")
        sbom = run_syft(target_path)
        progress.remove_task(task)

    components = sbom.get("components", [])
    component_count = len(components)
    console.print(f"[bold]Found[/] {component_count} components")

    all_vulns = []
    summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}

    if components and not sbom_only:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console,
            transient=True,
        ) as progress:
            task = progress.add_task("[yellow]Checking OSV.dev for vulnerabilities...[/]", total=len(components))
            checked = 0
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
                    checked += 1
                progress.update(task, advance=1)
            progress.remove_task(task)

        for v in all_vulns:
            sev = v["severity"].lower()
            if sev in summary:
                summary[sev] += 1
            else:
                summary["unknown"] += 1

        total_vulns = sum(summary.values())
        if total_vulns > 0:
            console.print(f"\n[bold]Found {total_vulns} vulnerabilities[/]")
            show_summary_table(summary)
            console.print()
            show_vuln_table(all_vulns)
        else:
            console.print(f"\n[green]\u2713 No vulnerabilities found[/] in {checked} packages checked")

        show_upsell()
    else:
        console.print(f"\n[green]\u2713 SBOM generated[/] \u2014 {component_count} components")

    return {
        "target": target_path,
        "component_count": component_count,
        "summary": summary,
        "vulnerabilities": all_vulns,
    }


@click.group(invoke_without_command=True)
@click.version_option(version="0.2.0", prog_name="vulnledger")
@click.pass_context
def cli(ctx):
    """VulnLedger - SBOM Generator & Vulnerability Tracker"""
    if ctx.invoked_subcommand is None:
        from .interactive import interactive_mode
        interactive_mode()


@cli.command()
@click.argument("target", type=click.Path(exists=True))
@click.option("--output", "-o", type=click.Path(), help="Write report to file")
@click.option("--format", "-f", type=click.Choice(["json", "summary"]), default="json")
@click.option("--sbom-only", is_flag=True, help="Skip vulnerability scan")
@click.option("--no-banner", is_flag=True, help="Skip banner")
def scan(target: str, output: str, format: str, sbom_only: bool, no_banner: bool):
    """Generate SBOM and scan TARGET for vulnerabilities."""
    if not no_banner:
        print_banner()

    report = scan_project_and_report(target, sbom_only=sbom_only)

    # Remove rich formatting for JSON-only output
    if output:
        with open(output, "w") as f:
            json.dump(report, f, indent=2)
        console.print(f"\n[dim]Report saved to: {output}[/]")
    else:
        console.print(json.dumps(report, indent=2))


@cli.command()
def version():
    """Show version information."""
    print_banner()
    console.print("[bold]Version:[/]  0.2.0")
    console.print("[bold]Engine:[/]   Syft")
    console.print("[bold]Vuln DB:[/]  OSV.dev")


if __name__ == "__main__":
    cli()
