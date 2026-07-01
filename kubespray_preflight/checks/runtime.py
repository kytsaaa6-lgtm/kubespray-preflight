"""Container runtime consistency.

* container_manager ↔ cri_socket
* cgroup driver consistency between container runtime and kubelet
* etcd_deployment_type sanity vs container_manager
"""

from __future__ import annotations

from ..kubespray_meta import KubesprayTree
from ..models import CheckResult, Finding, Severity
from ._util import timed

EXPECTED_SOCKETS = {
    "containerd": ("/run/containerd/containerd.sock", "unix:///run/containerd/containerd.sock"),
    "crio": ("/var/run/crio/crio.sock", "unix:///var/run/crio/crio.sock"),
    "cri-o": ("/var/run/crio/crio.sock", "unix:///var/run/crio/crio.sock"),
    "docker": ("/var/run/cri-dockerd.sock", "unix:///var/run/cri-dockerd.sock"),
}


def run(ctx: dict) -> CheckResult:
    tree: KubesprayTree = ctx["tree"]
    with timed("runtime") as result:
        merged = tree.all_vars()
        cm = str(merged.get("container_manager", "containerd")).lower()
        cri_socket = merged.get("cri_socket") or merged.get("kubelet_cri_socket")
        kubelet_cgroup = str(merged.get("kubelet_cgroup_driver") or "").lower()
        runtime_cgroup = str(
            merged.get("containerd_use_systemd_cgroup")
            if cm == "containerd"
            else merged.get("crio_use_systemd_cgroup")
            if cm in ("crio", "cri-o")
            else ""
        )

        result.findings.append(
            Finding(
                check="runtime",
                severity=Severity.INFO,
                title="런타임 변수",
                detail=(
                    f"container_manager={cm}\n"
                    f"cri_socket={cri_socket}\n"
                    f"kubelet_cgroup_driver={kubelet_cgroup or '(unset, default cgroupfs/systemd by version)'}\n"
                    f"runtime_systemd_cgroup_flag={runtime_cgroup}"
                ),
            )
        )

        # cri_socket 일관성
        if cri_socket and cm in EXPECTED_SOCKETS:
            if str(cri_socket) not in EXPECTED_SOCKETS[cm]:
                result.findings.append(
                    Finding(
                        check="runtime",
                        severity=Severity.ERROR,
                        title=f"container_manager={cm} 와 cri_socket={cri_socket} 가 어긋남",
                        suggestion=f"권장값: {EXPECTED_SOCKETS[cm]}",
                    )
                )

        # cgroup driver 일관성: 런타임이 systemd 면 kubelet 도 systemd
        if kubelet_cgroup:
            wants_systemd = str(runtime_cgroup).lower() in ("true", "1", "yes")
            if wants_systemd and kubelet_cgroup != "systemd":
                result.findings.append(
                    Finding(
                        check="runtime",
                        severity=Severity.ERROR,
                        title=f"런타임은 systemd cgroup 인데 kubelet_cgroup_driver={kubelet_cgroup}",
                        suggestion="kubelet_cgroup_driver=systemd 로 맞춰야 OOM/throttling 이상이 안 생깁니다.",
                    )
                )
            if (
                (not wants_systemd)
                and kubelet_cgroup == "systemd"
                and cm in ("containerd", "crio", "cri-o")
            ):
                result.findings.append(
                    Finding(
                        check="runtime",
                        severity=Severity.WARN,
                        title="kubelet 은 systemd cgroup 인데 런타임의 systemd cgroup 플래그가 꺼져 있음",
                        suggestion="둘 다 systemd 로 맞추는 것이 권장됩니다.",
                    )
                )

        # docker 는 신버전 kubespray 에서 deprecated
        if cm == "docker":
            result.findings.append(
                Finding(
                    check="runtime",
                    severity=Severity.WARN,
                    title="container_manager=docker 는 deprecated",
                    suggestion="containerd 또는 cri-o 사용을 권장합니다 (Kubernetes 1.24+).",
                )
            )
    return result
