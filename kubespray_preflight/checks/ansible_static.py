"""Static Ansible/YAML checks.

Runs (when available):

* ``yamllint`` over the inventory + roles
* ``ansible-playbook --syntax-check`` on the main cluster.yml
* ``ansible-lint`` (skipped if not installed)

These are 100% offline and modify nothing.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from ..models import CheckResult, Finding, Severity
from ._util import skipped, timed


def _which(name: str) -> bool:
    return shutil.which(name) is not None


def _run(cmd: list[str], cwd: Path, timeout: int = 120) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def run(ctx: dict) -> CheckResult:
    tree = ctx["tree"]
    root: Path = tree.root

    with timed("ansible_static") as result:
        # 1) yamllint
        if _which("yamllint"):
            for target in (tree.inventory_dir, root / "roles"):
                if not target.exists():
                    continue
                rc, out, err = _run(["yamllint", "-f", "parsable", str(target)], root, timeout=60)
                if rc != 0 and (out or err):
                    detail = (out + err).strip()
                    sample = "\n".join(detail.splitlines()[:30])
                    result.findings.append(
                        Finding(
                            check="ansible_static",
                            severity=Severity.WARN,
                            title=f"yamllint 경고: {target.relative_to(root)}",
                            detail=sample,
                            location=str(target),
                        )
                    )
        else:
            result.findings.append(
                Finding(
                    check="ansible_static",
                    severity=Severity.INFO,
                    title="yamllint 미설치 - YAML 정적 검사 생략",
                    suggestion="`pip install yamllint` 권장.",
                )
            )

        # 2) ansible-playbook --syntax-check on the main playbook(s)
        playbooks = [p for p in [root / "cluster.yml", root / "upgrade-cluster.yml"] if p.exists()]
        if not playbooks:
            result.findings.append(
                Finding(
                    check="ansible_static",
                    severity=Severity.WARN,
                    title="cluster.yml 을 찾지 못함",
                    detail=f"root={root}",
                )
            )
        elif _which("ansible-playbook"):
            for pb in playbooks:
                inv = ctx.get("inventory_path") or tree.inventory_dir
                rc, out, err = _run(
                    [
                        "ansible-playbook",
                        "--syntax-check",
                        "-i",
                        str(inv),
                        str(pb.relative_to(root)),
                    ],
                    root,
                    timeout=120,
                )
                combined = (out + err).strip()
                if rc != 0:
                    sample = "\n".join(combined.splitlines()[-40:])
                    result.findings.append(
                        Finding(
                            check="ansible_static",
                            severity=Severity.ERROR,
                            title=f"ansible-playbook --syntax-check 실패: {pb.name}",
                            detail=sample,
                            location=str(pb),
                            suggestion="패치 후 깨진 task/var 참조일 가능성이 큽니다. 마지막 패치 diff 를 확인하세요.",
                        )
                    )
                else:
                    result.findings.append(
                        Finding(
                            check="ansible_static",
                            severity=Severity.OK,
                            title=f"syntax-check OK: {pb.name}",
                        )
                    )
        else:
            result.findings.append(
                Finding(
                    check="ansible_static",
                    severity=Severity.WARN,
                    title="ansible-playbook 미설치 - syntax-check 생략",
                    suggestion="`pip install ansible-core` 후 재실행하면 가장 큰 가치를 얻습니다.",
                )
            )

        # 3) ansible-lint
        if _which("ansible-lint"):
            rc, out, err = _run(
                ["ansible-lint", "--parseable", "--nocolor", "-q"],
                root,
                timeout=180,
            )
            combined = (out + err).strip()
            if rc != 0 and combined:
                sample = "\n".join(combined.splitlines()[:40])
                result.findings.append(
                    Finding(
                        check="ansible_static",
                        severity=Severity.WARN,
                        title="ansible-lint 경고",
                        detail=sample,
                    )
                )
        else:
            result.findings.append(
                Finding(
                    check="ansible_static",
                    severity=Severity.INFO,
                    title="ansible-lint 미설치 - skip",
                )
            )

    return result
