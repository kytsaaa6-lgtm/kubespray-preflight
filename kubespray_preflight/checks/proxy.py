"""HTTP proxy / no_proxy sanity.

If ``http_proxy`` or ``https_proxy`` are set (very common in
enterprise air-gapped environments), ``no_proxy`` MUST contain:

* every node IP / hostname
* the API-server VIP / LB address / domain name
* the service and pod CIDRs
* localhost / 127.0.0.0/8

Missing entries cause containerd / kubelet / kubectl to send internal
traffic through the corporate proxy, which then fails or rate-limits.
"""

from __future__ import annotations

import ipaddress
from typing import Iterable

from ..kubespray_meta import KubesprayTree
from ..models import CheckResult, Finding, Severity
from ._util import timed


def _split_no_proxy(s: str) -> list[str]:
    return [t.strip() for t in s.replace(";", ",").split(",") if t.strip()]


def _no_proxy_covers(target: str, no_proxy: Iterable[str]) -> bool:
    """Best-effort match. Supports plain hostnames, suffixes (.foo.bar),
    IPs, and CIDR entries."""
    target = target.strip()
    if not target:
        return True
    try:
        target_ip = ipaddress.ip_address(target)
    except ValueError:
        target_ip = None

    for entry in no_proxy:
        if entry == "*":
            return True
        if entry == target:
            return True
        if target_ip is not None:
            try:
                net = ipaddress.ip_network(entry, strict=False)
                if target_ip in net:
                    return True
            except ValueError:
                pass
            continue
        # hostname suffix match: '.example.com' or 'example.com'
        ent = entry if entry.startswith(".") else "." + entry
        tgt = target if target.startswith(".") else "." + target
        if tgt.endswith(ent):
            return True
    return False


def run(ctx: dict) -> CheckResult:
    tree: KubesprayTree = ctx["tree"]
    with timed("proxy") as result:
        merged = tree.all_vars()
        http_p = merged.get("http_proxy") or merged.get("HTTP_PROXY")
        https_p = merged.get("https_proxy") or merged.get("HTTPS_PROXY")
        no_p = merged.get("no_proxy") or merged.get("NO_PROXY") or ""
        additional = merged.get("additional_no_proxy") or ""

        if not (http_p or https_p):
            result.findings.append(
                Finding(
                    check="proxy",
                    severity=Severity.INFO,
                    title="http_proxy / https_proxy 미설정 → 점검 생략",
                )
            )
            return result

        no_proxy_entries = _split_no_proxy(str(no_p)) + _split_no_proxy(str(additional))
        result.findings.append(
            Finding(
                check="proxy",
                severity=Severity.INFO,
                title="proxy 변수",
                detail=(
                    f"http_proxy={http_p}\n"
                    f"https_proxy={https_p}\n"
                    f"no_proxy 항목 {len(no_proxy_entries)}개"
                ),
            )
        )

        targets: list[tuple[str, str]] = []
        for h in tree.hosts.values():
            if h.ansible_host:
                targets.append((f"node_ip:{h.name}", h.ansible_host))
            targets.append((f"node_name:{h.name}", h.name))

        for k in (
            "apiserver_vip",
            "haproxy_vip",
            "vip_address",
            "kube_apiserver_vip",
            "kube_vip_address",
            "kube_vip_lb_ip",
            "control_plane_vip",
            "apiserver_loadbalancer_domain_name",
        ):
            v = merged.get(k)
            if isinstance(v, str) and v:
                targets.append((k, v))
        ext = merged.get("loadbalancer_apiserver")
        if isinstance(ext, dict) and ext.get("address"):
            targets.append(("loadbalancer_apiserver.address", str(ext["address"])))

        # 클러스터 CIDR 도 no_proxy 에 명시 권장
        for k in ("kube_service_addresses", "kube_pods_subnet"):
            v = merged.get(k)
            if isinstance(v, str) and v:
                targets.append((k, v))

        # localhost 는 항상 있어야 함
        targets.append(("localhost", "127.0.0.1"))
        targets.append(("localhost", "localhost"))

        missing: list[tuple[str, str]] = []
        for label, t in targets:
            if not _no_proxy_covers(t, no_proxy_entries):
                missing.append((label, t))

        if not missing:
            result.findings.append(
                Finding(
                    check="proxy",
                    severity=Severity.OK,
                    title="no_proxy 가 모든 내부 대상을 커버합니다",
                )
            )
            return result

        for label, t in missing:
            sev = (
                Severity.ERROR
                if label.startswith(
                    ("node_", "apiserver_", "kube_vip", "haproxy_vip", "vip_", "loadbalancer_")
                )
                else Severity.WARN
            )
            result.findings.append(
                Finding(
                    check="proxy",
                    severity=sev,
                    title=f"no_proxy 에 빠짐: {t}  ({label})",
                    suggestion="containerd/kubelet 가 사내 프록시로 내부 트래픽을 보내 실패하기 쉽습니다.",
                )
            )
    return result
