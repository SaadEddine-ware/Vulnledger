import click
import json
import math
import re
import sys
import subprocess
import os
import httpx
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

from rich import box
from rich.text import Text

from . import configure_stdio_utf8

configure_stdio_utf8()
console = Console()

# Keep all displayed text ASCII: Windows consoles default to cp1252 and Rich's
# legacy Windows renderer raises UnicodeEncodeError on non-cp1252 glyphs.
BANNER = """[bold red]##   ##[/]  [bold]VulnLedger[/] [dim]v0.2.1[/]
[bold red]##===##[/]  [dim]SBOM Generator & Vulnerability Scanner[/]
"""


def print_banner():
    console.print(BANNER)


def run_syft(target_path: str) -> dict:
    # Syft may be installed outside PATH (common on Windows) or pinned by CI.
    syft_bin = os.environ.get("VULNLEDGER_SYFT") or "syft"
    env = os.environ.copy()
    env.setdefault("SYFT_PYTHON_GUESS_UNPINNED_REQUIREMENTS", "true")
    try:
        result = subprocess.run(
            [syft_bin, target_path, "-o", "cyclonedx-json"],
            capture_output=True, text=True, timeout=120,
            encoding="utf-8", errors="replace", env=env,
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
        console.print("  macOS/Linux: curl -sSfL get.anchore.io/syft | sh -s -- -b /usr/local/bin")
        console.print("  Windows:     winget install -e --id Anchore.Syft")
        console.print("Or set VULNLEDGER_SYFT to the path of the Syft binary.")
        sys.exit(1)
    except json.JSONDecodeError as e:
        console.print(f"[red]Failed to parse Syft output:[/] {e}", style="bold red")
        sys.exit(1)


def _as_list(value) -> list:
    """OSV fields are optional and are sometimes explicitly null."""
    return value if isinstance(value, list) else []


_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_CVSS_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_SEVERITY_ALIASES = {
    "CRIT": "CRITICAL",
    "MODERATE": "MEDIUM",
    "MED": "MEDIUM",
    "NONE": "UNKNOWN",
}


def _normalize_severity(raw: object) -> str | None:
    """Map a textual severity to one of the CLI's summary buckets."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    token = raw.strip().upper()
    token = _SEVERITY_ALIASES.get(token, token)
    return token if token in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"} else None


def _cvss_base_score(vector: object) -> float | None:
    """Compute the CVSS v3.x base score from an OSV `severity[].score` vector."""
    if not isinstance(vector, str) or not vector.upper().startswith("CVSS:3"):
        return None
    metrics = {}
    for part in vector.split("/")[1:]:
        key, sep, value = part.partition(":")
        if sep:
            metrics[key.strip().upper()] = value.strip().upper()
    scope_changed = metrics.get("S", "U") == "C"
    try:
        av = _CVSS_AV[metrics["AV"]]
        ac = _CVSS_AC[metrics["AC"]]
        pr = (_CVSS_PR_C if scope_changed else _CVSS_PR_U)[metrics["PR"]]
        ui = _CVSS_UI[metrics["UI"]]
        c, i, a = (_CVSS_CIA[metrics["C"]], _CVSS_CIA[metrics["I"]], _CVSS_CIA[metrics["A"]])
    except KeyError:
        return None

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = (7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15) if scope_changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw_score = (impact + exploitability) * 1.08 if scope_changed else impact + exploitability
    # CVSS "Roundup": smallest number with one decimal place >= raw_score.
    return math.ceil(min(raw_score, 10.0) * 10 - 1e-9) / 10


def extract_severity(vuln: dict) -> str:
    """Extract severity from an OSV record.

    GitHub Advisory records use database_specific.severity; spec-compliant OSV
    records use the top-level severity[] array with CVSS v3 vectors. Support
    both, plus the per-ecosystem severity used by some affected[] entries.
    """
    if not isinstance(vuln, dict):
        return "UNKNOWN"
    db = vuln.get("database_specific")
    if isinstance(db, dict):
        mapped = _normalize_severity(db.get("severity"))
        if mapped:
            return mapped
    for affected in _as_list(vuln.get("affected")):
        if not isinstance(affected, dict):
            continue
        affected_db = affected.get("database_specific")
        if isinstance(affected_db, dict):
            mapped = _normalize_severity(affected_db.get("severity"))
            if mapped:
                return mapped
    for entry in _as_list(vuln.get("severity")):
        if not isinstance(entry, dict):
            continue
        score = entry.get("score", "")
        mapped = _normalize_severity(score)
        if mapped:
            return mapped
        base = _cvss_base_score(score)
        if base is None:
            continue
        if base >= 9.0:
            return "CRITICAL"
        if base >= 7.0:
            return "HIGH"
        if base >= 4.0:
            return "MEDIUM"
        if base > 0:
            return "LOW"
    return "UNKNOWN"


def _normalized_package_name(name: object) -> str:
    """PEP 503-ish normalization; harmless for other ecosystems."""
    if not isinstance(name, str):
        return ""
    return re.sub(r"[-_.]+", "-", name).casefold()


def _purl_name_candidates(purl: object) -> list[str]:
    if not isinstance(purl, str) or not purl:
        return []
    path = purl.split("?", 1)[0].split("#", 1)[0]
    parts = [part for part in path.split("/") if part]
    if not parts:
        return []
    name = parts[-1]
    candidates = [name]
    if len(parts) >= 2:
        scope = parts[-2]
        if scope.startswith("%40"):
            candidates.insert(0, "@" + scope[3:] + "/" + name)
        elif scope.startswith("@"):
            candidates.insert(0, scope + "/" + name)
    return candidates


def _affected_matches_package(affected: dict, package_name: str | None, ecosystem: str | None) -> bool:
    """Avoid taking a fix from another package in a multi-package advisory."""
    pkg = affected.get("package")
    if not isinstance(pkg, dict):
        pkg = {}
    if package_name:
        wanted = _normalized_package_name(package_name)
        candidates = [pkg.get("name", "")] + _purl_name_candidates(pkg.get("purl", ""))
        known_names = {name for c in candidates if (name := _normalized_package_name(c))}
        # An affected entry with no package identity is inconclusive, not a
        # mismatch; only reject entries that name a different package.
        if known_names and wanted not in known_names:
            return False
    if ecosystem:
        eco = str(pkg.get("ecosystem") or "").split(":", 1)[0].strip().casefold()
        wanted_eco = str(ecosystem).split(":", 1)[0].strip().casefold()
        if eco and wanted_eco and eco != wanted_eco:
            return False
    return True


def extract_fix_version(vuln: dict, package_name: str | None = None,
                        ecosystem: str | None = None) -> str:
    """Return the fixed version from OSV `affected[].ranges[].events[]`.

    Only consider affected entries for the queried package/ecosystem, and
    prefer SEMVER/ECOSYSTEM ranges over GIT ranges (a commit hash is not a
    usable version). Returns "unfixed" when no fix event is present.
    """
    if not isinstance(vuln, dict):
        return "unfixed"

    git_fix = None
    for affected in _as_list(vuln.get("affected")):
        if not isinstance(affected, dict) or not _affected_matches_package(affected, package_name, ecosystem):
            continue
        ranges = _as_list(affected.get("ranges"))
        ordered = sorted(
            ranges,
            key=lambda r: 0 if isinstance(r, dict)
            and str(r.get("type", "")).upper() in ("SEMVER", "ECOSYSTEM") else 1,
        )
        for rng in ordered:
            if not isinstance(rng, dict):
                continue
            is_git = str(rng.get("type", "")).upper() == "GIT"
            for event in _as_list(rng.get("events")):
                if not isinstance(event, dict):
                    continue
                fixed = event.get("fixed")
                if not isinstance(fixed, str) or not fixed.strip():
                    continue
                if is_git:
                    if git_fix is None:  # last resort only
                        git_fix = fixed.strip()
                else:
                    return fixed.strip()
    if git_fix:
        return git_fix

    # Tolerate older/non-OSV payloads that put events at the top level.
    for event in _as_list(vuln.get("events")):
        if isinstance(event, dict):
            fixed = event.get("fixed")
            if isinstance(fixed, str) and fixed.strip():
                return fixed.strip()
    return "unfixed"


def lookup_osv(package_name: str, version: str,
               ecosystem: str = "PyPI") -> tuple[list, str | None]:
    """Query OSV and return ``(vulns, warning)``.

    ``warning`` is None only when the query completed successfully. An empty
    vuln list paired with a warning means "not checked", never "no findings".
    Callers must aggregate warnings and mark the scan partial.
    """
    try:
        resp = httpx.post(
            "https://api.osv.dev/v1/query",
            json={"package": {"name": package_name, "ecosystem": ecosystem}, "version": version},
            timeout=15,
        )
        if resp.status_code != 200:
            return [], (f"OSV query failed for {package_name}=={version} "
                        f"(HTTP {resp.status_code})")
        data = resp.json()
        if not isinstance(data, dict):
            return [], f"unexpected OSV response for {package_name}=={version}"
        vulns = []
        for v in _as_list(data.get("vulns")):
            if not isinstance(v, dict):
                continue
            cve_id = v.get("id") or "UNKNOWN"
            aliases = [a for a in _as_list(v.get("aliases")) if isinstance(a, str)]
            display_id = aliases[0] if aliases else cve_id
            url = (
                f"https://nvd.nist.gov/vuln/detail/{display_id}" if display_id.startswith("CVE")
                else f"https://osv.dev/vulnerability/{cve_id}"
            )
            vulns.append({
                "cve_id": display_id,
                "severity": extract_severity(v),
                "package_name": package_name,
                "installed_version": version,
                "fixed_version": extract_fix_version(v, package_name, ecosystem),
                "description": str(v.get("summary") or "")[:300],
                "url": url,
            })
        return vulns, None
    except Exception as exc:
        # Keep scanning other packages, but report the gap to the caller.
        return [], (f"OSV lookup failed for {package_name}=={version} "
                    f"({type(exc).__name__}: {exc})")


def split_lookup_result(result) -> tuple[list, str | None]:
    """Normalize ``lookup_osv`` output.

    Accepts the structured ``(vulns, warning)`` result and the dict variant,
    plus a bare list for backward compatibility with older callers/mocks.
    """
    if isinstance(result, dict):
        warning = result.get("warning")
        return _as_list(result.get("vulns")), (str(warning) if warning else None)
    if isinstance(result, tuple) and len(result) == 2:
        vulns, warning = result
        return _as_list(vulns), (str(warning) if warning else None)
    return _as_list(result), None


def map_ecosystem(syft_type: str) -> str | None:
    """Map a Syft artifact/purl type to an OSV ecosystem.

    Unknown types return None. Guessing PyPI would answer a query that OSV
    was never asked, producing a false "clean" result.
    """
    lowered = str(syft_type or "").strip().lower()
    if lowered.startswith("pkg:"):  # accept a full purl type prefix too
        lowered = lowered[4:]
    mapping = {
        # Syft artifact types and purl type aliases both reach this function.
        "python": "PyPI", "pypi": "PyPI", "npm": "npm",
        "gem": "RubyGems", "rubygems": "RubyGems",
        "go-module": "Go", "golang": "Go", "go": "Go",
        "java-archive": "Maven", "maven": "Maven",
        "nuget": "NuGet", "rust-crate": "crates.io", "cargo": "crates.io",
        "crates.io": "crates.io", "deb": "Debian", "rpm": "Red Hat",
        "apk": "Alpine",
    }
    for key, val in mapping.items():
        if key == lowered or key in lowered:
            return val
    return None


def component_ecosystem(comp: dict) -> str | None:
    """Best-effort OSV ecosystem for a CycloneDX component, None if unknown."""
    if not isinstance(comp, dict):
        return None
    purl = comp.get("purl", "")
    if isinstance(purl, str) and purl:
        head = purl.split("/", 1)[0]
        purl_type = head[4:] if head.startswith("pkg:") else head
        mapped = map_ecosystem(purl_type)
        if mapped:
            return mapped
    # Syft emits its own ecosystem hint when purl is absent or unmapped.
    for prop in _as_list(comp.get("properties")):
        if (isinstance(prop, dict)
                and prop.get("name") in ("syft:package:type", "syft:artifact:type")):
            mapped = map_ecosystem(prop.get("value", ""))
            if mapped:
                return mapped
    # CycloneDX "type" is the last fallback ("library" is not an ecosystem).
    return map_ecosystem(comp.get("type", ""))


def severity_style(severity: str):
    styles = {
        "CRITICAL": "bold white on red",
        "HIGH": "bold white on #f57c00",
        "MEDIUM": "black on #fbc02d",
        "LOW": "white on #388e3c",
        "UNKNOWN": "white on #9e9e9e",
    }
    return styles.get(severity.upper(), "white on #9e9e9e")


def print_scan_warnings(warnings: list[str]):
    """Print unchecked-package details without interpreting dynamic text as markup."""
    if not warnings:
        return
    console.print(Text(
        f"WARNING: PARTIAL SCAN - {len(warnings)} check(s) incomplete:",
        style="bold yellow",
    ))
    for warning in warnings[:20]:
        console.print(Text(f"  - {warning}", style="yellow"))
    if len(warnings) > 20:
        console.print(Text(f"  ... and {len(warnings) - 20} more", style="yellow"))


def show_vuln_table(vulns: list, warnings: list[str] | None = None):
    if vulns:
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
    print_scan_warnings(warnings or [])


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

    components = [c for c in sbom.get("components", []) if c.get("type") != "file"]
    component_count = len(components)
    console.print(f"[bold]Found[/] {component_count} components")

    all_vulns = []
    summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    warnings = []
    checked = 0
    unchecked = 0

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
            for comp in components:
                name = comp.get("name", "")
                version = comp.get("version", "")
                if not name or not version:
                    unchecked += 1
                    warnings.append(
                        f"component missing name/version "
                        f"({name or '<unknown>'}=={version or '<unknown>'}) - not checked"
                    )
                    progress.update(task, advance=1)
                    continue
                ecosystem = component_ecosystem(comp)
                if not ecosystem:
                    unchecked += 1
                    purl = comp.get("purl", "")
                    warnings.append(
                        f"unsupported ecosystem for {name}=={version} "
                        f"(purl={purl or 'none'}) - package not checked"
                    )
                    progress.update(task, advance=1)
                    continue
                found, warning = split_lookup_result(lookup_osv(name, version, ecosystem))
                all_vulns.extend(found)
                if warning:
                    unchecked += 1
                    warnings.append(warning)
                else:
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
            show_vuln_table(all_vulns, warnings)
        elif warnings:
            console.print(
                f"\n[yellow]PARTIAL SCAN[/] - no vulnerabilities found in "
                f"{checked} completed checks; {unchecked} package(s) could not be checked"
            )
            print_scan_warnings(warnings)
        else:
            console.print(f"\n[green]OK - No vulnerabilities found[/] in {checked} packages checked")

    else:
        console.print(f"\n[green]OK - SBOM generated[/] - {component_count} components")

    partial = bool(warnings)
    return {
        "target": target_path,
        "component_count": component_count,
        "checked": checked,
        "unchecked": unchecked,
        "partial": partial,
        "status": "INCOMPLETE" if partial else "COMPLETE",
        "warnings": warnings,
        "summary": summary,
        "vulnerabilities": all_vulns,
    }


@click.group(invoke_without_command=True)
@click.version_option(version="0.2.1", prog_name="vulnledger")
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

    if report and report.get("partial"):
        # Exit codes: 0 complete/clean, 1 fatal, 2 incomplete, 3 findings.
        raise SystemExit(2)


@cli.command()
def version():
    """Show version information."""
    print_banner()
    console.print("[bold]Version:[/]  0.2.1")
    console.print("[bold]Engine:[/]   Syft")
    console.print("[bold]Vuln DB:[/]  OSV.dev")


@cli.command()
def reset():
    """Reset terminal settings (recover from a crashed interactive mode)."""
    if os.name != "posix":
        console.print("[yellow]stty is POSIX-only; nothing to reset here.[/]")
        return
    subprocess.run(["stty", "sane"], capture_output=True)
    console.print("[green]Terminal restored.[/]")


if __name__ == "__main__":
    cli()
