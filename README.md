# VulnLedger CLI

[![CI](https://github.com/AKUMA-creator-ng/Vulnledger/actions/workflows/ci.yml/badge.svg)](https://github.com/AKUMA-creator-ng/Vulnledger/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10+-blue.svg)]()
[![License](https://img.shields.io/badge/license-AGPL--3.0-red.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.2.0-green.svg)]()

Generate Software Bill of Materials (SBOM) and scan dependencies for known vulnerabilities — in one command. Open-source, free, no account required.

```
$ vulnledger scan ./my-project

  ▄   ▄  VulnLedger v0.2.0
  ▀█▄▄█▀  SBOM Generator & Vulnerability Scanner

  Found 217 components

  Severity   Count
  ──────────────────
  CRITICAL       1
  HIGH           7
  MEDIUM         0
  LOW            4
  UNKNOWN       12
  ──────────────────
  TOTAL         24
```

## Install

```bash
# Requires Syft for SBOM generation
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin

# Install VulnLedger
pip install vulnledger
```

## Usage

```bash
# Scan a project
vulnledger scan /path/to/project

# Interactive mode
vulnledger

# Save report to JSON
vulnledger scan /path/to/project -o report.json

# SBOM only (skip vulnerability check)
vulnledger scan /path/to/project --sbom-only
```

## Features

- **CycloneDX SBOM** — generated via Syft, industry-standard format
- **Vulnerability scanning** — checks packages against OSV.dev (no local DB)
- **20+ ecosystems** — Python, npm, Go, Maven, Cargo, NuGet, RubyGems, and more
- **Interactive TUI** — `vulnledger` with no args enters a rich terminal interface
- **JSON export** — `--output` flag for CI/CD pipelines
- **Rich summaries** — color-coded severity tables, CVE details, upsell panels

## Requirements

- **Python 3.10+**
- **[Syft](https://github.com/anchore/syft)** — install with the curl command above

## Development

```bash
git clone https://github.com/AKUMA-creator-ng/Vulnledger.git
cd Vulnledger
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Run the CLI
python -m cli.main scan ./my-project
```

## License

AGPL-3.0
