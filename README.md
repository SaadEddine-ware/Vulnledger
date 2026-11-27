<p align="center">
  <img src="./assets/vulnledger-hero-v2.svg" alt="VulnLedger v2: SBOM generation and vulnerability scanning with deterministic CI exit codes" width="100%">
</p>

<p align="center">
  <strong>Know what is in your project. Fail when the scan is not trustworthy.</strong>
</p>

<p align="center">
  <a href="https://github.com/SaadEddine-ware/Vulnledger/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/SaadEddine-ware/Vulnledger/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://www.python.org/downloads/"><img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-00ffcc?style=for-the-badge&labelColor=0d1117"></a>
  <a href="https://github.com/SaadEddine-ware/Vulnledger/releases"><img alt="Version v0.2.1" src="https://img.shields.io/badge/version-v0.2.1-28c840?style=for-the-badge&labelColor=0d1117"></a>
  <a href="https://img.shields.io/badge/design-v2-ff2e88?style=for-the-badge&labelColor=0d1117"><img alt="README design v2" src="https://img.shields.io/badge/design-v2-ff2e88?style=for-the-badge&labelColor=0d1117"></a>
  <a href="LICENSE"><img alt="License AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-ff2e88?style=for-the-badge&labelColor=0d1117"></a>
  <a href="https://github.com/anchore/syft/releases/tag/v1.57.2"><img alt="Syft v1.57.2" src="https://img.shields.io/badge/syft-v1.57.2-febc2e?style=for-the-badge&labelColor=0d1117"></a>
  <a href="https://osv.dev/"><img alt="OSV.dev" src="https://img.shields.io/badge/lookup-OSV.dev-ff5f57?style=for-the-badge&labelColor=0d1117"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> •
  <a href="#why-vulnledger">Why</a> •
  <a href="#install">Install</a> •
  <a href="#usage">Usage</a> •
  <a href="#exit-codes">Exit codes</a> •
  <a href="#troubleshooting">Troubleshooting</a> •
  <a href="#development">Development</a> •
  <a href="#publishing-to-pypi">Publishing</a>
</p>

---

<a id="quick-start"></a>

## 01 / Quick start

From source:

```bash
git clone https://github.com/SaadEddine-ware/Vulnledger.git
cd Vulnledger
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
vulnledger ./my-project
```

From PyPI after the first v2 release:

```bash
python -m pip install vulnledger-v2
vulnledger ./my-project
```

> **Windows support:** use the `vulnledger` console script or `python -m cli.simple_cli`. The legacy `python -m cli.main` interactive/Click UI is POSIX/best-effort and not the supported CI path.

<a id="why-vulnledger"></a>

## 02 / Why VulnLedger

| Signal | What you get |
|---|---|
| **Local inventory** | CycloneDX SBOM generation with Syft, before any vulnerability lookup. |
| **Real vulnerability checks** | OSV.dev lookups by package name, version, and ecosystem. |
| **Safe failure** | Partial or unsupported scans are marked `INCOMPLETE`; they never become clean or compliant. |
| **CI-native** | Deterministic exit codes `0`, `1`, `2`, and `3` for pipelines and scripts. |
| **No account required** | No API key, no SaaS lock-in, no dashboard dependency. |

<p align="center">
  <img src="./assets/vulnledger-demo-v2.svg" alt="Animated VulnLedger v2 terminal scan demo" width="900">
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

<a id="what-it-does"></a>

## 03 / What it does

- **Generates SBOM** - CycloneDX JSON inventory via Syft.
- **Checks vulnerabilities** - queries OSV.dev by package/version/ecosystem.
- **Fails safely** - partial/incomplete scans are never reported as clean/compliant.
- **CI-ready** - deterministic exit codes and ASCII-safe output.
- **No account required** - no API key, no SaaS lock-in.

<a id="scan-flow"></a>

## 04 / How a scan works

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

<a id="install"></a>

## 05 / Install

### Requirements

| Requirement | Details |
|---|---|
| Python | 3.10+ |
| Syft | On `PATH`, or set `VULNLEDGER_SYFT` to the binary. Recommended `>= 1.57.x` (CI pinned to `v1.57.2`). |
| Network | Access to `https://api.osv.dev` for vulnerability lookups (SBOM generation is local). |

### 5.1 Install Syft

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

### 5.2 Install VulnLedger

From source, recommended while developing locally:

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

From PyPI when published:

```bash
python -m pip install vulnledger-v2
```

Optional extras:

```bash
python -m pip install -e ".[full]"   # legacy POSIX/best-effort image UI; adds Pillow
python -m pip install -e ".[test]"   # pytest
```

### 5.3 Verify install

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

<a id="usage"></a>

## 06 / Usage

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

### CI gate example

```yaml
- name: VulnLedger scan
  run: vulnledger .
```

`INCOMPLETE` and `FINDINGS` return non-zero exit codes, so the step fails by default.

<a id="exit-codes"></a>

## 07 / Exit codes

| Code | State | Meaning | CI suggestion |
|---:|---|---|---|
| `0` | CLEAN | Scan completed, no findings, no incomplete checks | Pass |
| `1` | FATAL | Invalid path, Syft failure, parse/network/runtime failure | Fail |
| `2` | INCOMPLETE | Some packages could not be checked | Fail or manual review; not compliance evidence |
| `3` | FINDINGS | Scan completed and vulnerabilities were found | Fail or policy-based gate |

> `INCOMPLETE` is never reported as clean/compliant.

<a id="troubleshooting"></a>

## 08 / Troubleshooting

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
<summary><strong>Terminal display looks glitchy in legacy cmd.exe</strong></summary>

This is usually font, code page, or window width rather than a scan failure. Use Windows Terminal, widen the window, or set:

```powershell
chcp 65001
set PYTHONIOENCODING=utf-8
set PYTHONUTF8=1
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

<a id="development"></a>

## 09 / Development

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

### CI / Quality

GitHub Actions (`.github/workflows/ci.yml`) runs:

- Hermetic unit/CLI matrix on Ubuntu + Windows, Python 3.10/3.12/3.13: `pytest -m "not integration"`
- Pinned Syft smoke job on Ubuntu + Windows (Syft `v1.57.2`)
- Console-script smoke: `vulnledger --help`

<a id="publishing-to-pypi"></a>

## 10 / Publishing to PyPI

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

<a id="security"></a>

## 11 / Security / Reporting behavior

- Reports known vulnerabilities from OSV.dev; absence of findings is not a guarantee.
- Partial scans are marked `INCOMPLETE` and return exit code `2`.
- Do not treat incomplete scans as compliance evidence.

## 12 / Design assets

<p align="center">
  <img src="./assets/vulnledger-social-v2.svg" alt="VulnLedger v2 social preview card concept" width="720">
</p>

SVG sources live in `assets/`: hero, animated terminal demo, and social card concept.

## License

AGPL-3.0. See [LICENSE](LICENSE).
