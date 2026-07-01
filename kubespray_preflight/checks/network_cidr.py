"""Network CIDR sanity.

Checks the three principal kubespray subnets and confirms they don't
overlap with each other, with node IPs, with VIPs, or with the
loadbalancer address.

Variables checked:
* ``kube_service_addresses``       (Service ClusterIP CIDR)
* ``kube_pods_subnet``             (Pod CIDR)
* ``kube_network_node_prefix``     (per-node Pod CIDR length, sanity vs pod CIDR)
* ``calico_pool_cidr`` (alt for Pod CIDR)
* ``cilium_pool_cidr`` (alt for Pod CIDR)
"""

from __future__ import annotations

import ipaddress
from typing import Any

from ..kubespray_meta import KubesprayTree
from ..models import CheckResult, Finding, Severity
from ._util import timed

POD_CIDR_VARS = (
    "kube_pods_subnet",
    "calico_pool_cidr",
    "cilium_pool_cidr",
    "flannel_pod_cidr",
    "kube_pods_subnet_ipv6",
)
SVC_CIDR_VARS = (
    "kube_service_addresses",
    "kube_service_addresses_ipv6",
)


def _net(s: Any) -> ipaddress._BaseNetwork | None:
    if not isinstance(s, str):
        return None
    try:
        return ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None


def _addr(s: Any) -> ipaddress._BaseAddress | None:
    if not isinstance(s, str):
        return None
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        return None


def _overlaps(a: ipaddress._BaseNetwork, b: ipaddress._BaseNetwork) -> bool:
    return a.version == b.version and a.overlaps(b)


def run(ctx: dict) -> CheckResult:
    tree: KubesprayTree = ctx["tree"]
    with timed("network_cidr") as result:
        merged = tree.all_vars()

        svc_nets = [_net(merged.get(v)) for v in SVC_CIDR_VARS]
        pod_nets = [_net(merged.get(v)) for v in POD_CIDR_VARS]
        svc_nets = [n for n in svc_nets if n]
        pod_nets = [n for n in pod_nets if n]

        result.findings.append(
            Finding(
                check="network_cidr",
                severity=Severity.INFO,
                title="감지된 CIDR",
                detail=(
                    f"service: {[str(n) for n in svc_nets]}\npod    : {[str(n) for n in pod_nets]}"
                ),
            )
        )

        # service 와 pod CIDR 끼리 겹침
        for s in svc_nets:
            for p in pod_nets:
                if _overlaps(s, p):
                    result.findings.append(
                        Finding(
                            check="network_cidr",
                            severity=Severity.ERROR,
                            title=f"service CIDR ({s}) 와 pod CIDR ({p}) 가 겹침",
                            suggestion="서로 분리된 CIDR 를 사용하세요.",
                        )
                    )

        # service / pod CIDR 가 노드 IP 와 겹침
        node_ips = [_addr(h.ansible_host) for h in tree.hosts.values() if h.ansible_host]
        node_ips = [a for a in node_ips if a]
        for net in svc_nets + pod_nets:
            for ip in node_ips:
                if ip.version == net.version and ip in net:
                    result.findings.append(
                        Finding(
                            check="network_cidr",
                            severity=Severity.ERROR,
                            title=f"노드 IP {ip} 가 cluster CIDR {net} 안에 들어있음",
                            suggestion="노드 네트워크와 service/pod CIDR 가 분리되도록 설계하세요.",
                        )
                    )

        # VIP / external LB address 가 cluster CIDR 와 겹침
        vip_keys = (
            "apiserver_vip",
            "haproxy_vip",
            "vip_address",
            "kube_apiserver_vip",
            "kube_vip_address",
            "kube_vip_lb_ip",
            "control_plane_vip",
        )
        candidates = [(k, _addr(merged.get(k))) for k in vip_keys]
        ext = merged.get("loadbalancer_apiserver")
        if isinstance(ext, dict):
            candidates.append(("loadbalancer_apiserver.address", _addr(ext.get("address"))))
        for name, ip in candidates:
            if ip is None:
                continue
            for net in svc_nets + pod_nets:
                if ip.version == net.version and ip in net:
                    result.findings.append(
                        Finding(
                            check="network_cidr",
                            severity=Severity.ERROR,
                            title=f"{name}={ip} 가 cluster CIDR {net} 안에 위치",
                        )
                    )

        # node prefix sanity
        prefix = merged.get("kube_network_node_prefix")
        if prefix is not None and pod_nets:
            try:
                p = int(prefix)
                pod = pod_nets[0]
                if p <= pod.prefixlen:
                    result.findings.append(
                        Finding(
                            check="network_cidr",
                            severity=Severity.ERROR,
                            title=(
                                f"kube_network_node_prefix={p} 가 pod CIDR prefix({pod.prefixlen}) "
                                "이하 — 노드당 1개 미만의 서브넷"
                            ),
                            suggestion="node_prefix 는 pod CIDR prefix 보다 커야 합니다 (예: pod /16, node /24).",
                        )
                    )
                elif (p - pod.prefixlen) < 4:
                    expected_nodes = 2 ** (p - pod.prefixlen)
                    if expected_nodes < len(node_ips):
                        result.findings.append(
                            Finding(
                                check="network_cidr",
                                severity=Severity.WARN,
                                title=(
                                    f"node_prefix={p} 로 만들 수 있는 서브넷({expected_nodes}) 이 "
                                    f"노드 수({len(node_ips)}) 보다 적음"
                                ),
                            )
                        )
            except (TypeError, ValueError):
                pass
    return result
