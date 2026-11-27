import importlib
import io
import json
import os
import subprocess
import sys

import pytest
from rich.console import Console

from cli import main as cli_main
from cli import simple_cli


SBOM = {
    "components": [
        {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"}
    ]
}

OSV_VULN = {
    "id": "OSV-2024-0001",
    "aliases": ["CVE-2024-0001"],
    "database_specific": {"severity": "HIGH"},
    "summary": "example advisory",
    "affected": [
        {
            "package": {"name": "requests", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.31.1"}]}],
        }
    ],
}


class FakeResponse:
    status_code = 200

    def __init__(self, payload):
        self._payload = payload

    def json(self):
        return self._payload


def run_cli(*args, cwd=None):
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"  # Windows pipes default to cp1252
    return subprocess.run(
        [sys.executable, "-m", "cli.simple_cli", *args],
        capture_output=True,
        encoding="utf-8",  # decode child output as UTF-8, not the host locale
        errors="replace",
        cwd=cwd,
        env=env,
        timeout=60,
    )


# ─── subprocess smoke tests (no Syft required) ────────────────────────────
def test_help_exits_zero():
    result = run_cli("--help")
    assert result.returncode == 0
    assert "VULNLEDGER" in result.stdout.upper() or "USAGE" in result.stdout.upper()


def test_scan_nonexistent_path_fails_cleanly():
    result = run_cli("/nonexistent/project/path/xyz")
    assert result.returncode == 1
    assert "does not exist" in result.stdout.lower()


def test_cli_output_survives_cp1252_locale():
    """No PYTHONIOENCODING override: the CLI itself must emit safe output."""
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "cp1252"
    result = subprocess.run(
        [sys.executable, "-m", "cli.simple_cli", "--help"],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=60,
    )
    assert result.returncode == 0
    assert "UnicodeEncodeError" not in result.stderr
    assert "VULNLEDGER" in result.stdout.upper()


# ─── mocked scanner paths ──────────────────────────────────────────────────
def test_run_scan_without_syft_or_osv(monkeypatch, tmp_path):
    """Exercise the CLI-to-scanner glue with in-process doubles."""
    def fake_syft(path):
        return SBOM

    def fake_osv(name, version, ecosystem):
        assert (name, version, ecosystem) == ("requests", "2.31.0", "PyPI")
        return ([{
            "cve_id": "CVE-2024-00001",
            "severity": "HIGH",
            "package_name": name,
            "installed_version": version,
            "fixed_version": "2.32.0",
            "description": "",
            "url": "",
        }], None)

    # run_scan() imports these at call time, so patches land on the right seam.
    monkeypatch.setattr(cli_main, "run_syft", fake_syft)
    monkeypatch.setattr(cli_main, "lookup_osv", fake_osv)

    results = simple_cli.run_scan(str(tmp_path))

    assert "error" not in results
    assert results["summary"]["total_deps"] == 1
    assert results["summary"]["high"] == 1
    assert results["summary"]["checked"] == 1
    assert results["summary"]["unchecked"] == 0
    assert results["partial"] is False
    assert results["status"] == "COMPLETE"
    assert results["vulnerabilities"][0]["package"] == "requests"


def test_run_scan_ignores_file_components(monkeypatch, tmp_path):
    sbom = {
        "components": [
            {"type": "file", "name": "/requirements.txt"},
            {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"},
        ]
    }
    monkeypatch.setattr(cli_main, "run_syft", lambda path: sbom)
    monkeypatch.setattr(cli_main, "lookup_osv", lambda name, version, ecosystem: ([], None))

    results = simple_cli.run_scan(str(tmp_path))

    assert results["summary"]["total_deps"] == 1
    assert results["summary"]["unchecked"] == 0
    assert results["partial"] is False
    assert results["status"] == "COMPLETE"


def test_run_syft_honors_binary_override(monkeypatch):
    """Verify the subprocess contract without launching a real Syft binary."""
    calls = []

    class Completed:
        returncode = 0
        stdout = '{"components": []}'
        stderr = ""

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return Completed()

    monkeypatch.setattr(cli_main.subprocess, "run", fake_run)
    monkeypatch.setenv("VULNLEDGER_SYFT", "fake-syft")

    assert cli_main.run_syft(".") == {"components": []}
    assert calls[0][0] == ["fake-syft", ".", "-o", "cyclonedx-json"]
    assert calls[0][1]["encoding"] == "utf-8"
    assert calls[0][1]["env"]["SYFT_PYTHON_GUESS_UNPINNED_REQUIREMENTS"] == "true"


def test_scan_project_mocks_subprocess_and_http(tmp_path, monkeypatch):
    """Full report path with both external boundaries faked (no Syft/network)."""
    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, json.dumps(SBOM), "")

    def fake_post(url, **kwargs):
        assert url == "https://api.osv.dev/v1/query"
        assert kwargs["json"]["package"]["name"] == "requests"
        return FakeResponse({"vulns": [OSV_VULN]})

    monkeypatch.setattr(cli_main.subprocess, "run", fake_run)
    monkeypatch.setattr(cli_main.httpx, "post", fake_post)

    result = cli_main.scan_project_and_report(str(tmp_path))

    assert result["component_count"] == 1
    vuln = result["vulnerabilities"][0]
    assert vuln["cve_id"] == "CVE-2024-0001"
    assert vuln["severity"] == "HIGH"
    assert vuln["fixed_version"] == "2.31.1"


def test_scan_project_ignores_file_components(monkeypatch, tmp_path):
    sbom = {
        "components": [
            {"type": "file", "name": "/requirements.txt"},
            {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"},
        ]
    }
    monkeypatch.setattr(cli_main, "run_syft", lambda path: sbom)
    monkeypatch.setattr(
        cli_main.httpx, "post",
        lambda *a, **k: FakeResponse({"vulns": []}),
    )

    result = cli_main.scan_project_and_report(str(tmp_path))

    assert result["component_count"] == 1
    assert result["unchecked"] == 0
    assert result["partial"] is False
    assert result["status"] == "COMPLETE"


# ─── partial scan regressions ──────────────────────────────────────────────
def test_lookup_osv_reports_failure_instead_of_empty_success(monkeypatch):
    resp = FakeResponse({})
    resp.status_code = 503
    monkeypatch.setattr(cli_main.httpx, "post", lambda *a, **k: resp)

    vulns, warning = cli_main.lookup_osv("requests", "2.31.0", "PyPI")

    assert vulns == []
    assert warning and "HTTP 503" in warning


def test_lookup_osv_success_has_no_warning(monkeypatch):
    monkeypatch.setattr(
        cli_main.httpx, "post",
        lambda *a, **k: FakeResponse({"vulns": [OSV_VULN]}),
    )

    vulns, warning = cli_main.lookup_osv("requests", "2.31.0", "PyPI")

    assert warning is None
    assert vulns[0]["cve_id"] == "CVE-2024-0001"


def test_osv_failure_marks_simple_cli_scan_incomplete(monkeypatch, tmp_path):
    monkeypatch.setattr(cli_main, "run_syft", lambda path: SBOM)

    def fail_post(url, **kwargs):
        raise OSError("network down")

    monkeypatch.setattr(cli_main.httpx, "post", fail_post)

    results = simple_cli.run_scan(str(tmp_path))

    assert "error" not in results
    assert results["status"] == "INCOMPLETE"
    assert results["partial"] is True
    assert results["unchecked"] == 1
    assert results["vulnerabilities"] == []
    assert any("network down" in w for w in results["warnings"])

    buffer = io.StringIO()
    monkeypatch.setattr(
        simple_cli, "console",
        Console(file=buffer, width=120, theme=simple_cli.THEME),
    )
    simple_cli.render_scan_results(str(tmp_path), results)
    output = buffer.getvalue()
    assert "PARTIAL SCAN" in output
    assert "INCOMPLETE" in output
    assert "OK No vulnerabilities found" not in output
    assert "COMPLIANCE: MET" not in output


def test_unknown_ecosystem_is_skipped_and_partial(monkeypatch, tmp_path):
    sbom = {
        "components": [{
            "name": "mystery", "version": "1.0",
            "purl": "pkg:unknownpkg/mystery@1.0",
        }]
    }
    monkeypatch.setattr(cli_main, "run_syft", lambda path: sbom)
    calls = []

    def unexpected_post(*args, **kwargs):
        calls.append(args)
        raise AssertionError("OSV must not be queried for an unknown ecosystem")

    monkeypatch.setattr(cli_main.httpx, "post", unexpected_post)

    results = simple_cli.run_scan(str(tmp_path))

    assert calls == []
    assert results["partial"] is True
    assert results["unchecked"] == 1
    assert any("unsupported ecosystem" in w for w in results["warnings"])


def test_map_ecosystem_does_not_guess_pypi():
    assert cli_main.map_ecosystem("unknownpkg") is None
    assert cli_main.map_ecosystem("pkg:pypi/requests") == "PyPI"
    assert cli_main.map_ecosystem("npm") == "npm"
    assert cli_main.map_ecosystem("java-archive") == "Maven"


def test_component_ecosystem_uses_syft_property_when_purl_missing():
    comp = {
        "name": "flask", "version": "3.0", "type": "library",
        "properties": [{"name": "syft:package:type", "value": "python"}],
    }
    assert cli_main.component_ecosystem(comp) == "PyPI"
    assert cli_main.component_ecosystem({"type": "library"}) is None


def test_scan_project_surfaces_partial_warnings(monkeypatch, tmp_path):
    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, json.dumps(SBOM), "")

    def fail_post(url, **kwargs):
        raise OSError("osv offline")

    monkeypatch.setattr(cli_main.subprocess, "run", fake_run)
    monkeypatch.setattr(cli_main.httpx, "post", fail_post)

    buffer = io.StringIO()
    monkeypatch.setattr(cli_main, "console", Console(file=buffer, width=120))

    report = cli_main.scan_project_and_report(str(tmp_path))

    assert report["partial"] is True
    assert report["status"] == "INCOMPLETE"
    assert report["unchecked"] == 1
    assert report["warnings"]
    output = buffer.getvalue()
    assert "PARTIAL SCAN" in output
    assert "could not be checked" in output
    assert "OK - No vulnerabilities found" not in output


def test_click_scan_exits_two_on_partial(monkeypatch, tmp_path):
    from click.testing import CliRunner

    bad = FakeResponse({})
    bad.status_code = 503
    monkeypatch.setattr(cli_main, "run_syft", lambda path: SBOM)
    monkeypatch.setattr(cli_main.httpx, "post", lambda *a, **k: bad)

    result = CliRunner().invoke(
        cli_main.cli, ["scan", str(tmp_path), "--no-banner"],
    )

    assert result.exit_code == 2
    assert '"status": "INCOMPLETE"' in result.output
    assert "PARTIAL SCAN" in result.output


def _patch_simple_cli_main(monkeypatch, path, results):
    monkeypatch.setattr(sys, "argv", ["vulnledger", path])
    monkeypatch.setattr(simple_cli, "show_splash", lambda: None)
    monkeypatch.setattr(simple_cli, "show_scan_progress", lambda p: None)
    monkeypatch.setattr(simple_cli, "show_splash_compact", lambda: None)
    monkeypatch.setattr(simple_cli, "render_scan_results", lambda p, r: None)
    monkeypatch.setattr(simple_cli, "run_scan", lambda p: results)


def test_main_exit_code_two_for_incomplete_scan(monkeypatch, tmp_path):
    results = {
        "status": "INCOMPLETE",
        "partial": True,
        "unchecked": 1,
        "warnings": ["OSV lookup failed for requests==2.31.0 (OSError: down)"],
        "vulnerabilities": [],
        "summary": {},
    }
    _patch_simple_cli_main(monkeypatch, str(tmp_path), results)

    assert simple_cli.main() == 2


def test_main_exit_codes_for_clean_and_finding_scans(monkeypatch, tmp_path):
    clean = {
        "status": "COMPLETE", "partial": False, "unchecked": 0,
        "warnings": [], "vulnerabilities": [], "summary": {},
    }
    findings = {**clean, "vulnerabilities": [{"severity": "HIGH"}]}
    _patch_simple_cli_main(monkeypatch, str(tmp_path), clean)

    assert simple_cli.main() == 0

    monkeypatch.setattr(simple_cli, "run_scan", lambda p: findings)
    assert simple_cli.main() == 3


def test_fatal_scan_error_keeps_scan_failed_output(monkeypatch, tmp_path):
    def abort(path):
        raise SystemExit(1)

    monkeypatch.setattr(cli_main, "run_syft", abort)

    results = simple_cli.run_scan(str(tmp_path))

    assert results["error"]
    assert results["error_type"] == "SystemExit"

    buffer = io.StringIO()
    monkeypatch.setattr(
        simple_cli, "console",
        Console(file=buffer, width=120, theme=simple_cli.THEME),
    )
    simple_cli.render_scan_results(str(tmp_path), results)
    output = buffer.getvalue()
    assert "SCAN FAILED" in output
    assert "COMPLIANCE: MET" not in output


# ─── unit regressions ──────────────────────────────────────────────────────
def test_extract_fix_version_reads_osv_ranges():
    assert cli_main.extract_fix_version(OSV_VULN) == "2.31.1"
    assert cli_main.extract_fix_version({"affected": [{"ranges": [{"events": []}]}]}) == "unfixed"


def test_extract_fix_version_ignores_other_packages():
    vuln = {
        "affected": [
            {
                "package": {"name": "other-lib", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "9.9.9"}]}],
            },
            {
                "package": {"name": "requests", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "2.31.1"}]}],
            },
        ]
    }
    assert cli_main.extract_fix_version(vuln, "requests", "PyPI") == "2.31.1"


def test_extract_fix_version_prefers_version_range_over_git():
    vuln = {
        "affected": [{
            "package": {"name": "requests", "ecosystem": "PyPI"},
            "ranges": [
                {"type": "GIT", "events": [{"fixed": "abc123"}]},
                {"type": "ECOSYSTEM", "events": [{"fixed": "2.31.1"}]},
            ],
        }]
    }
    assert cli_main.extract_fix_version(vuln, "requests", "PyPI") == "2.31.1"


def test_extract_severity_supports_cvss_and_aliases():
    assert cli_main.extract_severity({
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
    }) == "CRITICAL"
    assert cli_main.extract_severity({"database_specific": {"severity": "MODERATE"}}) == "MEDIUM"
    assert cli_main.extract_severity({}) == "UNKNOWN"


def test_render_scan_results_shows_failure_not_clean_report(monkeypatch):
    import io
    from rich.console import Console

    buffer = io.StringIO()
    monkeypatch.setattr(simple_cli, "console", Console(file=buffer, width=120, theme=simple_cli.THEME))
    simple_cli.render_scan_results("project", {
        "error": "[Errno 2] no syft",
        "summary": {},
        "vulnerabilities": [],
    })
    output = buffer.getvalue()
    assert "SCAN FAILED" in output
    assert "[Errno 2] no syft" in output
    assert "COMPLIANCE: MET" not in output


def test_simple_cli_displays_scan_failure(monkeypatch, tmp_path):
    printed = []
    monkeypatch.setattr(sys, "argv", ["vulnledger", str(tmp_path)])
    monkeypatch.setattr(simple_cli, "show_splash", lambda: None)
    monkeypatch.setattr(simple_cli, "show_scan_progress", lambda path: None)
    monkeypatch.setattr(simple_cli, "show_splash_compact", lambda: None)
    monkeypatch.setattr(simple_cli, "render_scan_results", lambda path, results: None)
    monkeypatch.setattr(
        simple_cli,
        "run_scan",
        lambda path: {"error": "syft exploded", "summary": {}, "vulnerabilities": []},
    )
    monkeypatch.setattr(
        simple_cli.console, "print", lambda *args, **kwargs: printed.append(str(args[0]))
    )

    assert simple_cli.main() == 1
    assert any("syft exploded" in line for line in printed)


def test_interactive_module_imports_without_posix_tty(monkeypatch):
    """Windows has no termios/tty; importing cli.interactive must not crash."""
    with monkeypatch.context() as m:
        for module_name in ("termios", "tty", "select"):
            m.setitem(sys.modules, module_name, None)
        sys.modules.pop("cli.interactive", None)
        module = importlib.import_module("cli.interactive")
        assert callable(module.interactive_mode)
    sys.modules.pop("cli.interactive", None)  # re-import normally for later tests


def test_interactive_uses_plain_input_on_windows(monkeypatch):
    import cli.interactive as interactive

    fake_stdin = type("Stdin", (), {"isatty": staticmethod(lambda: True)})()
    monkeypatch.setattr(sys, "stdin", fake_stdin)
    monkeypatch.setattr(interactive, "termios", None)  # Windows condition
    monkeypatch.setattr("builtins.input", lambda prompt="": "C:\\project")

    assert interactive.get_project_path([], [], 40) == "C:\\project"


def test_package_root_is_importable():
    assert callable(simple_cli.main)
    assert callable(cli_main.cli)
