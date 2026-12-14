"""Test the deployed CLI entry point with malformed, synthetic stdin only."""
import json
from pathlib import Path
import subprocess
import sys


def test_isolated_cli_refuses_untrusted_stdin_before_cloud_access():
    script = Path(__file__).with_name("observe_private_boot.py")
    result = subprocess.run(
        [sys.executable, "-I", "-B", str(script), "serial",
         "--runtime", "sha256:" + "1" * 64,
         "--project", "synthetic-project", "--project-number", "123456789012",
         "--name", "synthetic-worker", "--zone", "us-central1-a",
         "--instance", "1234567890123456",
         "--start", "2026-12-13T12:00:00Z", "--end", "2026-12-13T12:15:00Z"],
        input=b"invalid-private-input\n{}\n", capture_output=True, timeout=5, env={},
    )
    assert result.returncode == 1
    assert not result.stderr
    assert json.loads(result.stdout) == {"input": {"observed": False, "refused": True}}
