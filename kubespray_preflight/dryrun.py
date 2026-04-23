"""Optional `ansible-playbook --check` driver.

Spawns ``ansible-playbook -i <inv> --check --diff cluster.yml`` and
streams the output. Intentionally NOT registered as a default check —
only run it when the user explicitly asks (``--dry-run``) and they
understand it requires reachable nodes (no changes are made because of
``--check``, but Ansible still connects).
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from .models import CheckResult, Finding, Severity


def run_check_mode(
    root: Path,
    inventory: Path,
    playbook: str = "cluster.yml",
    limit: str | None = None,
    extra_args: list[str] | None = None,
    timeout: int = 1800,
) -> CheckResult:
    result = CheckResult(name="dryrun")
    if not shutil.which("ansible-playbook"):
        result.findings.append(
            Finding(
                check="dryrun",
                severity=Severity.WARN,
                title="ansible-playbook 미설치 - dry-run 생략",
            )
        )
        return result

    cmd = [
        "ansible-playbook",
        "-i",
        str(inventory),
        "--check",
        "--diff",
        playbook,
    ]
    if limit:
        cmd += ["--limit", limit]
    if extra_args:
        cmd += extra_args

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(root),
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        result.findings.append(
            Finding(
                check="dryrun",
                severity=Severity.ERROR,
                title=f"dry-run 타임아웃 ({timeout}s)",
            )
        )
        return result

    output = (proc.stdout + proc.stderr).strip()
    tail = "\n".join(output.splitlines()[-200:])

    if proc.returncode == 0:
        result.findings.append(
            Finding(
                check="dryrun",
                severity=Severity.OK,
                title="ansible --check 성공",
                detail=tail[-4000:],
            )
        )
    else:
        result.findings.append(
            Finding(
                check="dryrun",
                severity=Severity.ERROR,
                title=f"ansible --check 실패 (rc={proc.returncode})",
                detail=tail[-4000:],
                suggestion="실패 task 의 모듈/var 참조를 패치 diff 와 비교하세요.",
            )
        )
    return result
