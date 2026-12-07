import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def action_runner(tmp_path):
    bash = shutil.which("bash")
    if os.name == "nt":
        bash = str(Path(os.environ["PROGRAMFILES"]) / "Git" / "bin" / "bash.exe")
    assert bash, "Bash is required to test the composite action"
    tools = tmp_path / "bin"
    tools.mkdir()
    uv = tools / "uv"
    uv.write_text('#!/usr/bin/env bash\nprintf "%s\\0" "$@" > "$CAPTURE"\nexit "${EXIT_CODE:-0}"\n')
    uv.chmod(0o755)
    capture = tmp_path / "arguments"
    env = {
        **os.environ,
        "PATH": str(tools) + os.pathsep + os.environ["PATH"],
        "GITHUB_ACTION_PATH": ROOT.as_posix(),
        "VULNPRIO_SCAN": "scan.csv",
        "VULNPRIO_FAIL_ON": "P1,P2",
        "VULNPRIO_WAIVERS": ".vulnprio-waivers",
        "VULNPRIO_INCLUDE_UNFIXED": "false",
        "CAPTURE": capture.as_posix(),
    }

    def run(**overrides):
        result = subprocess.run(
            [bash, (ROOT / "scripts" / "action_gate.sh").as_posix()],
            cwd=tmp_path,
            env={**env, **overrides},
            capture_output=True,
            text=True,
        )
        args = capture.read_bytes().decode().rstrip("\0").split("\0") if capture.exists() else []
        return result, args

    return run


def test_action_quotes_untrusted_paths_and_preserves_gate_failure(action_runner, tmp_path):
    scan = "scans/$(touch INJECTED); scan.csv"
    waiver = "waivers/it's a waiver"
    result, args = action_runner(VULNPRIO_SCAN=scan, VULNPRIO_WAIVERS=waiver, EXIT_CODE="1")
    assert result.returncode == 1
    assert args == [
        "run",
        "--project",
        ROOT.as_posix(),
        "--frozen",
        "--no-dev",
        "--python",
        "3.12",
        "vulnprio",
        "gate",
        "--fail-on=P1,P2",
        f"--waivers={waiver}",
        "--",
        scan,
    ]
    assert not (tmp_path / "INJECTED").exists()


def test_action_supports_custom_tiers_and_unfixed_findings(action_runner):
    result, args = action_runner(VULNPRIO_FAIL_ON="P1", VULNPRIO_INCLUDE_UNFIXED="true")
    assert result.returncode == 0
    assert "--fail-on=P1" in args and "--include-unfixed" in args


@pytest.mark.parametrize("value", ["yes", "", "false; exit 0"])
def test_action_rejects_invalid_boolean_before_running_the_gate(action_runner, value):
    result, args = action_runner(VULNPRIO_INCLUDE_UNFIXED=value)
    assert result.returncode == 2
    assert "include-unfixed" in result.stderr and args == []


def test_action_requires_a_scan(action_runner):
    result, args = action_runner(VULNPRIO_SCAN="")
    assert result.returncode == 2
    assert "scan input is required" in result.stderr and args == []
