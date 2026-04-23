"""Compute and report what's been customised vs upstream kubespray.

If a git remote / ref is configured, we run ``git fetch`` (read-only) and
``git diff <ref>...HEAD --stat`` to list customised files. We also flag
risky areas (templates, role tasks vs vars).
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

from ..models import CheckResult, Finding, Severity
from ._util import skipped, timed

RISKY_PATHS = (
    "roles/kubernetes/control-plane/",
    "roles/etcd/",
    "roles/network_plugin/",
    "roles/container-engine/",
    "roles/kubespray-defaults/",
)


def _git(args: list[str], cwd: Path, timeout: int = 60) -> tuple[int, str]:
    if not shutil.which("git"):
        return 127, "git not installed"
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def run(ctx: dict) -> CheckResult:
    cfg: dict[str, Any] = ctx.get("upstream") or {}
    ref = cfg.get("ref")
    if not ref:
        return skipped("custom_diff", "upstream.ref 미설정")

    tree = ctx["tree"]
    root: Path = tree.root

    with timed("custom_diff") as result:
        rc, out = _git(["rev-parse", "--is-inside-work-tree"], root, timeout=10)
        if rc != 0:
            result.findings.append(
                Finding(
                    check="custom_diff",
                    severity=Severity.WARN,
                    title="kubespray 디렉터리가 git 저장소가 아님",
                    detail=out,
                )
            )
            return result

        # Optional: ensure ref is reachable, try to fetch from a configured remote
        remote = cfg.get("remote")
        if remote:
            _git(["remote", "add", "kspf-upstream", remote], root, timeout=10)
            rc, out = _git(["fetch", "--depth", "1", "kspf-upstream", ref], root, timeout=120)
            if rc != 0:
                result.findings.append(
                    Finding(
                        check="custom_diff",
                        severity=Severity.WARN,
                        title=f"git fetch 실패 (ref={ref})",
                        detail=out,
                    )
                )

        rc, out = _git(["diff", "--stat", f"{ref}...HEAD"], root, timeout=60)
        if rc != 0:
            result.findings.append(
                Finding(
                    check="custom_diff",
                    severity=Severity.WARN,
                    title=f"git diff 실패 (ref={ref})",
                    detail=out,
                )
            )
            return result

        if not out.strip():
            result.findings.append(
                Finding(
                    check="custom_diff",
                    severity=Severity.OK,
                    title=f"upstream {ref} 와 동일",
                )
            )
            return result

        rc, names_out = _git(["diff", "--name-only", f"{ref}...HEAD"], root, timeout=60)
        files = names_out.splitlines() if rc == 0 else []
        risky = [f for f in files if any(f.startswith(p) for p in RISKY_PATHS)]

        result.findings.append(
            Finding(
                check="custom_diff",
                severity=Severity.INFO,
                title=f"upstream({ref}) 대비 변경 파일 {len(files)}개",
                detail=out[:4000],
                evidence={"files": files, "risky": risky},
            )
        )
        if risky:
            result.findings.append(
                Finding(
                    check="custom_diff",
                    severity=Severity.WARN,
                    title=f"위험 영역 패치 {len(risky)}개",
                    detail="\n".join(risky[:30]),
                    suggestion="control-plane / etcd / network_plugin 패치는 회귀 테스트 우선순위입니다.",
                )
            )
    return result
