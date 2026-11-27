"""Real-Syft smoke test, excluded from the default unit run.

Syft catalogs a local directory offline, so this stays deterministic. OSV.dev
lookups are deliberately not exercised here; they are faked in the unit tests.
Set VULNLEDGER_SYFT if Syft is installed outside PATH.
"""

import os
import shutil

import pytest

from cli.main import run_syft


_SYFT = os.environ.get("VULNLEDGER_SYFT") or "syft"


@pytest.mark.integration
@pytest.mark.skipif(shutil.which(_SYFT) is None, reason="Syft not installed")
def test_real_syft_reads_requirements_txt(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")

    sbom = run_syft(str(tmp_path))

    names = {c.get("name", "").lower() for c in sbom.get("components", [])}
    assert "requests" in names
