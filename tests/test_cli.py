import subprocess
import sys
import tempfile
from pathlib import Path


def run_cli(*args, cwd=None):
    return subprocess.run(
        [sys.executable, "-m", "cli.simple_cli", *args],
        capture_output=True,
        text=True,
        cwd=cwd,
        timeout=60,
    )


def test_help_exits_zero():
    result = run_cli("--help")
    assert result.returncode == 0
    assert "VULNLEDGER" in result.stdout.upper() or "USAGE" in result.stdout.upper()


def test_scan_nonexistent_path_fails_cleanly():
    result = run_cli("/nonexistent/project/path/xyz")
    assert result.returncode == 1
    assert "does not exist" in result.stdout.lower()


def test_scan_installed_package():
    with tempfile.TemporaryDirectory() as tmp:
        pkg = Path(tmp) / "pkg"
        pkg.mkdir()
        (pkg / "requirements.txt").write_text("requests==2.31.0\n")
        (pkg / "app.py").write_text("import requests\n")
        result = run_cli(str(pkg))
        assert result.returncode == 0
        assert "requests" in result.stdout.lower()
