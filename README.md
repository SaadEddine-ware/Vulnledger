# VulnLedger CLI

[![CI](https://github.com/AKUMA-creator-ng/Vulnledger/actions/workflows/ci.yml/badge.svg)](https://github.com/AKUMA-creator-ng/Vulnledger/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10+-blue.svg)]()
[![License](https://img.shields.io/badge/license-AGPL--3.0-red.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.2.0-green.svg)]()

Generate Software Bill of Materials (SBOM) and scan dependencies for known vulnerabilities — in one command. Open-source, free, no account required.

```
$ vulnledger ./my-project

                        .:==+*###**+==:.
                    .:=+*#%%#%%%%%%%#%%*+=:.
                  :=*#%%#%%%%%%%%%%%%%%%#%%*=:.
                :=*%%%%#%%%%%%%%%%%%%%%#%%%%%*=:
               =*%%%%%%*+==--::::--==+*%%%%%%%*=.
              =*%%%%*=:                    :=*%%%%*=.
             =*%%#*-.                          .-*#%%*=.
            -#%%*=.          ............          .=*%%#-
           .+%%+.          .::::::::::::::.          .+%%+.
           -%%*          .::      VULN      ::.          *%%-
           -%%*         .::    LEDGER ◄◄    ::.         *%%-
           -%%*         .::      VULN      ::.         *%%-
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

  ● initializing vulnledger engine v1.0.0
  ● loading SBOM catalog (SPDX · CycloneDX · SWID)
  ● loading CVE/NVD & GHSA advisory feeds
  ● loading compliance rulesets (EU CRA · NIST SSDF · ISO 27001)
  ● ready — awaiting target

  CRITICAL 1   HIGH 7   MEDIUM 0   LOW 4   total deps 217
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
# Scan a project (interactive — splash + path prompt + report)
vulnledger /path/to/project

# Non-interactive (path as argument)
vulnledger /path/to/project

# Help
vulnledger --help
```

## Features

- **CycloneDX SBOM** — generated via Syft, industry-standard format
- **Vulnerability scanning** — checks packages against OSV.dev (no local DB)
- **20+ ecosystems** — Python, npm, Go, Maven, Cargo, NuGet, RubyGems, and more
- **ASCII art banner** — works in every terminal, IDE, CI/CD, and AI coding assistant
- **Color-coded severity tables** — Rich-powered output
- **No account required** — fully free and open-source

## Requirements

- **Python 3.10+**
- **[Syft](https://github.com/anchore/syft)** — install with the curl command above

## Development

```bash
git clone https://github.com/AKUMA-creator-ng/Vulnledger.git
cd Vulnledger
python -m venv venv
source venv/bin/activate
pip install -e .

# Run the CLI
vulnledger ./my-project
```

## License

AGPL-3.0
