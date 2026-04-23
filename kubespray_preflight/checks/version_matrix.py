"""Version compatibility matrix.

Static, opinionated checks against well-known Kubernetes <-> component
compatibility windows. Errs on the side of WARN rather than ERROR
because new combinations may become valid before this matrix is updated.
"""

from __future__ import annotations

from packaging.version import InvalidVersion, Version

from ..kubespray_meta import KubesprayTree, collect_versions
from ..models import CheckResult, Finding, Severity
from ._util import timed


def _v(s: str) -> Version | None:
    try:
        return Version(s.lstrip("v").split("-")[0])
    except (InvalidVersion, AttributeError):
        return None


# kube_version => (containerd_min, etcd_min, etcd_max)
KUBE_COMPAT: list[tuple[str, str, str, str]] = [
    ("1.27", "1.6.0", "3.5.0", "3.5.99"),
    ("1.28", "1.6.0", "3.5.0", "3.5.99"),
    ("1.29", "1.6.0", "3.5.10", "3.5.99"),
    ("1.30", "1.7.0", "3.5.10", "3.5.99"),
    ("1.31", "1.7.0", "3.5.13", "3.5.99"),
    ("1.32", "1.7.0", "3.5.15", "3.5.99"),
]


def run(ctx: dict) -> CheckResult:
    tree: KubesprayTree = ctx["tree"]
    with timed("version_matrix") as result:
        versions = collect_versions(tree)
        result.findings.append(
            Finding(
                check="version_matrix",
                severity=Severity.INFO,
                title="버전 변수",
                detail="\n".join(f"- {k} = {v}" for k, v in versions.items()),
                evidence=versions,
            )
        )

        kube = _v(versions.get("kube_version", ""))
        cd = _v(versions.get("containerd_version", ""))
        etcd = _v(versions.get("etcd_version", ""))

        if not kube:
            result.findings.append(
                Finding(
                    check="version_matrix",
                    severity=Severity.WARN,
                    title="kube_version 을 파싱하지 못함",
                )
            )
            return result

        kube_minor = f"{kube.major}.{kube.minor}"
        rule = next((r for r in KUBE_COMPAT if r[0] == kube_minor), None)
        if not rule:
            result.findings.append(
                Finding(
                    check="version_matrix",
                    severity=Severity.INFO,
                    title=f"kube {kube_minor} 는 내장 매트릭스에 없음 - 수동 확인 권장",
                )
            )
            return result

        _, cd_min_s, etcd_min_s, etcd_max_s = rule
        cd_min, etcd_min, etcd_max = _v(cd_min_s), _v(etcd_min_s), _v(etcd_max_s)

        if cd and cd_min and cd < cd_min:
            result.findings.append(
                Finding(
                    check="version_matrix",
                    severity=Severity.ERROR,
                    title=f"containerd {cd} < 권장 최소 {cd_min} (kube {kube_minor})",
                    suggestion="containerd_version 을 올리거나, kube_version 을 호환되는 마이너로 맞추세요.",
                )
            )

        if etcd and etcd_min and etcd_max:
            if etcd < etcd_min or etcd > etcd_max:
                result.findings.append(
                    Finding(
                        check="version_matrix",
                        severity=Severity.ERROR,
                        title=f"etcd {etcd} 가 kube {kube_minor} 권장 범위 [{etcd_min}, {etcd_max}] 밖",
                        suggestion="etcd_version 을 권장 범위로 조정하세요.",
                    )
                )
    return result
