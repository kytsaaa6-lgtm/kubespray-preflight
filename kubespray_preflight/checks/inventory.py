"""Inventory structure validation.

Confirms the inventory has the groups kubespray expects, that hosts are
not duplicated across mutually-exclusive groups, that names follow
RFC 1123 (Kubernetes node-name rule), and that VIP / loadbalancer
addresses don't collide with host IPs.
"""

from __future__ import annotations

import re

from ..kubespray_meta import KubesprayTree
from ..models import CheckResult, Finding, Severity
from ._util import timed

REQUIRED_GROUPS = {"kube_control_plane", "kube_node", "etcd"}
RECOMMENDED_VARS = ["kube_version", "container_manager"]

VIP_LIKE_KEYS = (
    "apiserver_vip",
    "haproxy_vip",
    "vip_address",
    "kube_apiserver_vip",
    "kube_vip_address",
    "kube_vip_lb_ip",
    "control_plane_vip",
)

# RFC 1123 lowercase label: a-z 0-9 and '-', start/end alphanumeric, <= 63 chars.
RFC1123_LABEL = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")


def run(ctx: dict) -> CheckResult:
    tree: KubesprayTree = ctx["tree"]
    with timed("inventory") as result:
        present = set(tree.groups)
        missing = REQUIRED_GROUPS - present

        if "kube_control_plane" in missing and "kube-master" in present:
            missing.remove("kube_control_plane")
            result.findings.append(
                Finding(
                    check="inventory",
                    severity=Severity.WARN,
                    title="kube-master 그룹 사용 중 (deprecated)",
                    detail="신버전 kubespray 는 kube_control_plane 을 씁니다. inventory 마이그레이션 권장.",
                )
            )

        if missing:
            result.findings.append(
                Finding(
                    check="inventory",
                    severity=Severity.ERROR,
                    title=f"필수 그룹 누락: {sorted(missing)}",
                    suggestion="inventory 의 [kube_control_plane], [kube_node], [etcd] 섹션을 확인하세요.",
                )
            )

        if not tree.hosts:
            result.findings.append(
                Finding(
                    check="inventory",
                    severity=Severity.CRITICAL,
                    title="호스트가 0개",
                    suggestion="inventory 파일을 잘못 가리키고 있는지, 파싱 가능한 형식인지 확인하세요.",
                )
            )

        cp = set(tree.groups.get("kube_control_plane", [])) | set(
            tree.groups.get("kube-master", [])
        )
        wk = set(tree.groups.get("kube_node", []))
        etcd = set(tree.groups.get("etcd", []))

        result.findings.append(
            Finding(
                check="inventory",
                severity=Severity.INFO,
                title="인벤토리 통계",
                detail=(
                    f"hosts={len(tree.hosts)}, groups={len(tree.groups)}, "
                    f"control_plane={len(cp)}, node={len(wk)}, etcd={len(etcd)}"
                ),
            )
        )

        if cp and len(cp) % 2 == 0:
            result.findings.append(
                Finding(
                    check="inventory",
                    severity=Severity.WARN,
                    title=f"control_plane 노드 수가 짝수({len(cp)})",
                    suggestion="HA 정족수를 위해 1, 3, 5 같은 홀수가 권장됩니다.",
                )
            )
        if etcd and len(etcd) % 2 == 0:
            result.findings.append(
                Finding(
                    check="inventory",
                    severity=Severity.WARN,
                    title=f"etcd 노드 수가 짝수({len(etcd)})",
                    suggestion="etcd raft 정족수를 위해 1, 3, 5 같은 홀수여야 합니다.",
                )
            )

        ips: dict[str, list[str]] = {}
        for h in tree.hosts.values():
            if h.ansible_host:
                ips.setdefault(h.ansible_host, []).append(h.name)
        for ip, names in ips.items():
            if len(names) > 1:
                result.findings.append(
                    Finding(
                        check="inventory",
                        severity=Severity.ERROR,
                        title=f"동일 ansible_host={ip} 가 여러 호스트에 매핑",
                        detail=f"hosts: {names}",
                    )
                )

        # RFC 1123 — Kubernetes 는 노드 이름이 소문자 RFC 1123 label 이어야 함.
        for hname in tree.hosts:
            if not RFC1123_LABEL.match(hname):
                result.findings.append(
                    Finding(
                        check="inventory",
                        severity=Severity.ERROR,
                        title=f"호스트명 RFC 1123 label 위반: {hname!r}",
                        suggestion="kubelet 가 노드를 등록할 때 거부합니다. 소문자/숫자/'-' 만, 63자 이하.",
                    )
                )

        merged = tree.all_vars()

        # cluster_name 도 RFC 1123
        cn = merged.get("cluster_name")
        if isinstance(cn, str):
            for label in cn.split("."):
                if not RFC1123_LABEL.match(label):
                    result.findings.append(
                        Finding(
                            check="inventory",
                            severity=Severity.WARN,
                            title=f"cluster_name 의 라벨 {label!r} 가 RFC 1123 위반",
                        )
                    )
                    break

        host_ip_set = {h.ansible_host for h in tree.hosts.values() if h.ansible_host}

        for var in VIP_LIKE_KEYS:
            val = merged.get(var)
            if isinstance(val, str) and val in host_ip_set:
                result.findings.append(
                    Finding(
                        check="inventory",
                        severity=Severity.ERROR,
                        title=f"VIP 변수 {var}={val} 가 inventory 호스트 IP 와 충돌",
                        suggestion="VIP 는 어떤 노드의 1차 IP 와도 절대 같으면 안 됩니다.",
                    )
                )

        ext_lb = merged.get("loadbalancer_apiserver")
        if isinstance(ext_lb, dict) and ext_lb.get("address") in host_ip_set:
            result.findings.append(
                Finding(
                    check="inventory",
                    severity=Severity.ERROR,
                    title=f"loadbalancer_apiserver.address={ext_lb['address']} 가 호스트 IP 와 충돌",
                )
            )

        for var in RECOMMENDED_VARS:
            if var not in merged:
                result.findings.append(
                    Finding(
                        check="inventory",
                        severity=Severity.WARN,
                        title=f"권장 변수 미정의: {var}",
                        detail="kubespray defaults 에는 있지만, inventory group_vars 에 명시 권장.",
                    )
                )
    return result
