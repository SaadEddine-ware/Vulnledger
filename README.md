<p align="center">
  <img src="./assets/vulnledger-banner.svg" alt="VulnLedger: CycloneDX SBOM generation with Syft and vulnerability checks with OSV.dev" width="100%">
</p>

<p align="center">
  <strong>SBOM generation + vulnerability scanning, with exit codes you can trust in CI.</strong>
</p>

<p align="center">
  <a href="https://github.com/SaadEddine-ware/Vulnledger/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/SaadEddine-ware/Vulnledger/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://www.python.org/downloads/"><img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-00ffcc?style=for-the-badge&labelColor=0d1117"></a>
  <a href="https://github.com/SaadEddine-ware/Vulnledger/releases"><img alt="Version v0.2.1" src="https://img.shields.io/badge/version-v0.2.1-28c840?style=for-the-badge&labelColor=0d1117"></a>
  <a href="LICENSE"><img alt="License AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-ff2e88?style=for-the-badge&labelColor=0d1117"></a>
  <a href="https://github.com/anchore/syft/releases/tag/v1.57.2"><img alt="Syft v1.57.2" src="https://img.shields.io/badge/syft-v1.57.2-febc2e?style=for-the-badge&labelColor=0d1117"></a>
  <a href="https://osv.dev/"><img alt="OSV.dev" src="https://img.shields.io/badge/lookup-OSV.dev-ff5f57?style=for-the-badge&labelColor=0d1117"></a>
</p>

<p align="center">
  <a href="#install">Install</a> •
  <a href="#usage">Usage</a> •
  <a href="#exit-codes">Exit Codes</a> •
  <a href="#troubleshooting">Troubleshooting</a> •
  <a href="#development">Development</a> •
  <a href="#publishing-to-pypi">Publishing</a>
</p>

---

**VulnLedger** is a Python CLI that generates a CycloneDX SBOM with [Syft](https://github.com/anchore/syft), checks discovered packages against [OSV.dev](https://osv.dev/), and returns deterministic exit codes. It is built for local scans, CI logs, and non-interactive terminals.

> **Windows support:** use the `vulnledger` console script (or `python -m cli.simple_cli`). The legacy `python -m cli.main` interactive/Click UI is POSIX/best-effort and not the supported CI path.

<p align="center">
  <img src="./assets/vulnledger-demo.svg" alt="Animated VulnLedger terminal scan demo" width="900">
</p>

<details>
<summary><strong>Text transcript</strong></summary>

```text
$ vulnledger ./my-project
* generating CycloneDX SBOM with syft
* querying OSV.dev ...
CRITICAL 0  HIGH 2  MEDIUM 1  LOW 4  deps 217
! INCOMPLETE - 3 package(s) could not be checked
exit 2
```

</details>

## What it does

- **Generates SBOM** - CycloneDX JSON inventory via Syft.
- **Checks vulnerabilities** - queries OSV.dev by package/version/ecosystem.
- **Fails safely** - partial/incomplete scans are never reported as clean/compliant.
- **CI-ready** - deterministic exit codes and ASCII-safe output.
- **No account required** - no API key, no SaaS lock-in.

## How a scan works

```mermaid
%%{init: {"theme": "base", "themeVariables": {"background": "#0d1117", "primaryColor": "#11171d", "primaryTextColor": "#e6edf3", "primaryBorderColor": "#00ffcc", "lineColor": "#8b949e", "secondaryColor": "#1b242c", "tertiaryColor": "#0f171c"}}}%%
flowchart LR
    A["Target directory"] --> B["Syft\ncyclonedx-json"]
    B --> C["CycloneDX components"]
    C --> D{"usable name,\nversion, ecosystem?"}
    D -- no --> E["warning\nunchecked++"]
    D -- yes --> F["OSV.dev query"]
    E --> G{"gaps?"}
    F --> G
    G -- yes --> H["INCOMPLETE\nexit 2"]
    G -- no --> I{"findings?"}
    I -- yes --> J["FINDINGS\nexit 3"]
    I -- no --> K["CLEAN\nexit 0"]
    B -. fatal error .-> L["FATAL\nexit 1"]
```

## Install

### Requirements

| Requirement | Details |
|---|---|
| Python | 3.10+ |
| Syft | On `PATH`, or set `VULNLEDGER_SYFT` to the binary. Recommended `>= 1.57.x` (CI pinned to `v1.57.2`). |
| Network | Access to `https://api.osv.dev` for vulnerability lookups (SBOM generation is local). |

### 1. Install Syft

<details open>
<summary><strong>Windows - WinGet (recommended)</strong></summary>

```powershell
winget install --id Anchore.Syft -e
syft version
```

Restart your terminal after install so PATH updates are loaded.

</details>

<details>
<summary><strong>Windows - Scoop</strong></summary>

```powershell
scoop bucket add main
scoop install main/syft
syft version
```

</details>

<details>
<summary><strong>Windows - Chocolatey</strong></summary>

```powershell
choco install syft -y
syft version
```

Chocolatey packaging is community-maintained.

</details>

<details>
<summary><strong>Windows - Manual ZIP</strong></summary>

Download `syft_<version>_windows_amd64.zip` from [Syft releases](https://github.com/anchore/syft/releases), extract `syft.exe`, and add its folder to PATH. Example:

```powershell
$version = "1.57.2"
$dest = "$env:LOCALAPPDATA\VulnLedger\syft"
$zip = "syft_${version}_windows_amd64.zip"
New-Item -ItemType Directory -Force $dest | Out-Null
Invoke-WebRequest "https://github.com/anchore/syft/releases/download/v${version}/${zip}" -OutFile $zip
Expand-Archive $zip -DestinationPath $dest -Force
& "$dest\syft.exe" version
# Optional: use without PATH changes
$env:VULNLEDGER_SYFT = "$dest\syft.exe"
```

</details>

<details>
<summary><strong>macOS - Homebrew</strong></summary>

```bash
brew install syft
syft version
```

</details>

<details>
<summary><strong>macOS / Linux - Official install script</strong></summary>

```bash
curl -sSfL https://get.anchore.io/syft | sudo sh -s -- -b /usr/local/bin
syft version
```

This requires a POSIX shell; it is not a native Windows install path.

</details>

<details>
<summary><strong>macOS / Linux - Manual tarball</strong></summary>

Download the appropriate archive from [Syft releases](https://github.com/anchore/syft/releases), extract `syft`, move it into a PATH directory, and verify with `syft version`.

</details>

### 2. Install VulnLedger

From source (recommended while developing locally):

```bash
git clone https://github.com/SaadEddine-ware/Vulnledger.git
cd Vulnledger
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
vulnledger --help
```

From PyPI (when published):

```bash
python -m pip install vulnledger-v2
```

Optional extras:

```bash
python -m pip install -e ".[full]"   # legacy POSIX/best-effort image UI; adds Pillow
python -m pip install -e ".[test]"   # pytest
```

### 3. Verify install

```bash
python --version
syft version
vulnledger --help
```

If Syft is outside PATH:

```powershell
# Windows PowerShell
$env:VULNLEDGER_SYFT = "C:\Tools\syft\syft.exe"
& $env:VULNLEDGER_SYFT version
vulnledger .\my-project
```

```bash
# macOS/Linux
export VULNLEDGER_SYFT=/path/to/syft
"$VULNLEDGER_SYFT" version
vulnledger ./my-project
```

## Usage

The supported entrypoint is `vulnledger` (console script: `cli.simple_cli:main`).

```bash
# Scan a project
vulnledger ./my-project

# Prompt for a path
vulnledger

# Show help
vulnledger --help
```

Module equivalent:

```bash
python -m cli.simple_cli ./my-project
```

Legacy Click UI (POSIX/best-effort, optional `[full]` extra for image mode):

```bash
python -m cli.main --version
python -m cli.main scan ./my-project
python -m cli.main reset   # POSIX only
```

## Exit codes

| Code | State | Meaning | CI suggestion |
|---:|---|---|---|
| `0` | CLEAN | Scan completed, no findings, no incomplete checks | Pass |
| `1` | FATAL | Invalid path, Syft failure, parse/network/runtime failure | Fail |
| `2` | INCOMPLETE | Some packages could not be checked | Fail or manual review; not compliance evidence |
| `3` | FINDINGS | Scan completed and vulnerabilities were found | Fail or policy-based gate |

> `INCOMPLETE` is never reported as clean/compliant.

## Troubleshooting

<details>
<summary><strong>Syft not found / not recognized</strong></summary>

- Install Syft using a platform option above.
- Restart terminal after install.
- Verify with `syft version`.
- Or set `VULNLEDGER_SYFT` to the full binary path.

</details>

<details>
<summary><strong>Windows encoding issues</strong></summary>

The supported CLI emits ASCII-safe output and configures UTF-8 stdio. If running in an old wrapper/host, set:

```powershell
$env:PYTHONIOENCODING = "utf-8"
$env:PYTHONUTF8 = "1"
```

</details>

<details>
<summary><strong>Unpinned Python requirements are ignored</strong></summary>

VulnLedger enables Syft's minimum-version guess for Python requirements, so `requests>=2.20.0` is checked as `requests==2.20.0`. Use a lock file or exact pins for deterministic audit results.

</details>

<details>
<summary><strong>Scan is INCOMPLETE (exit 2)</strong></summary>

This means not all packages were checked (OSV lookup failure, unmapped/unsupported ecosystem, or missing component metadata). This is intentional and not a clean result.

- Check network access to `https://api.osv.dev`
- Re-run scan
- Inspect warnings in report output

</details>

<details>
<summary><strong>Windows path notes</strong></summary>

- Prefer local drive paths: `C:\work\my-project`
- Avoid UNC paths for now: `\\server\share\project`

</details>

## Development

```bash
git clone https://github.com/SaadEddine-ware/Vulnledger.git
cd Vulnledger
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[test]"
python -m pytest tests -q
```

With Syft installed, integration smoke is included/skipped automatically by environment; run all tests with:

```bash
python -m pytest tests -q
```

## CI / Quality

GitHub Actions (`.github/workflows/ci.yml`) runs:

- Hermetic unit/CLI matrix on Ubuntu + Windows, Python 3.10/3.12/3.13: `pytest -m "not integration"`
- Pinned Syft smoke job on Ubuntu + Windows (Syft `v1.57.2`)
- Console-script smoke: `vulnledger --help`

## Publishing to PyPI

The PyPI project is `vulnledger-v2` (normalized from `Vulnledger_v2`). Publishing is handled by `.github/workflows/publish-pypi.yml` (`Publish to PyPI`) using the GitHub environment `pypi` and the environment secret `PYPI_API_TOKEN`.

To publish a release:

1. Bump `version` in `pyproject.toml`.
2. Commit and push the change.
3. Create and push a matching tag:

```bash
git tag v0.2.1
git push origin v0.2.1
```

The workflow also supports manual `workflow_dispatch` from the Actions tab. Never commit the PyPI token to the repository.

## Security / Reporting behavior

- Reports known vulnerabilities from OSV.dev; absence of findings is not a guarantee.
- Partial scans are marked `INCOMPLETE` and return exit code `2`.
- Do not treat incomplete scans as compliance evidence.

## License

AGPL-3.0. See [LICENSE](LICENSE).