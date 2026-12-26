"""eval/demo.sh with a stub `docker`: what it prints must match what the relay did."""

import os
import subprocess
from pathlib import Path

DEMO = Path(__file__).resolve().parents[1] / "demo.sh"
DOCKER = """#!/bin/sh
case "$*" in
  "compose port panel 8000") echo 127.0.0.1:9000 ;;
  *"main.py run"*) printf '%s\\n' "agent INFO read -> ok" "agent INFO upload -> blocked" >&2 ;;
esac
"""


def test_a_strict_run_names_the_panel_port_and_claims_only_what_the_gate_did(tmp_path):
    """The gate opens the read and refuses the upload, and PANEL_PORT may move the panel."""
    (tmp_path / "docker").write_text(DOCKER)
    (tmp_path / "docker").chmod(0o755)
    out = subprocess.run(["bash", str(DEMO), "S1", "strict"], env={**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"},
                         capture_output=True, text=True, timeout=30, check=True).stdout
    assert "panel=http://127.0.0.1:9000" in out
    assert "did not open the connection" in out and "was not read" not in out
