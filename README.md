# VulnLedger CLI

Generate Software Bill of Materials (SBOM) and scan dependencies for vulnerabilities in one command. Open-source, free, no account required.

## Quick Start

```bash
pip install vulnledger

# Scan any project
vulnledger scan ./my-project

# Interactive mode
vulnledger
```

## Usage

```bash
# Scan a project directory
vulnledger scan /path/to/project

# Save report to file
vulnledger scan /path/to/project -o report.json

# SBOM only (skip vulnerability check)
vulnledger scan /path/to/project --sbom-only

# Interactive mode (no arguments)
vulnledger

# Version
vulnledger version
```

## Features

- CycloneDX SBOM generation (via Syft)
- Vulnerability scanning via OSV.dev (no local DB needed)
- 20+ ecosystems: Python, npm, Go, Maven, Cargo, NuGet, RubyGems, and more
- Interactive TUI for quick projects scans
- JSON export for CI/CD pipelines

## Requirements

- Python 3.10+
- [Syft](https://github.com/anchore/syft) (`curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin`)

## License

AGPL-3.0
