"""HAProxy / load-balancer TCP connectivity checks.

Verifies that:
1. HAProxy VIP:api_port 가 TCP 로 열려 있는지 (재설치 시나리오에서 기존 LB 확인).
2. HAProxy VIP:health_port 가 TCP 로 열려 있는지 (Keepalived health check 포트).
3. 각 control-plane backend 노드가 api_port 로 TCP 접근 가능한지.

VIP / backends 는 명시 설정이 없으면 kubespray inventory 의
haproxy / kube_control_plane 그룹에서 자동 추출합니다.

신규 설치 전에는 LB 와 CP 모두 아직 없으므로 TCP 실패는 WARN 으로 처리합니다.
재설치 시나리오에서는 심각도를 높이고 싶다면 config 에서
``haproxy_network.strict: true`` 를 지정하세요.
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from ..kubespray_meta import KubesprayTree
from ..models import CheckResult, Finding, Severity
from ._util import skipped, timed


def _tcp_check(host: str, port: int, timeout: int) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, ""
    except OSError as exc:
        return False, str(exc)


def run(ctx: dict) -> CheckResult:
    cfg: dict[str, Any] = ctx.get("haproxy_network") or {}
    tree: KubesprayTree = ctx["tree"]

    with timed("haproxy_network") as result:
        # VIP 자동 탐지
        vip: str | None = cfg.get("vip")
        if not vip:
            haproxy_hosts = tree.groups.get("haproxy") or []
            if haproxy_hosts:
                h = tree.hosts.get(haproxy_hosts[0])
                vip = h.ansible_host if h else None

        if not vip:
            result.skipped = True
            result.skip_reason = (
                "haproxy VIP 미설정 (haproxy 그룹 없음 + haproxy_network.vip 미지정)"
            )
            result.findings.append(
                Finding(
                    check="haproxy_network",
                    severity=Severity.INFO,
                    title="skip: haproxy_network.vip 미설정 + inventory haproxy 그룹 없음",
                )
            )
            return result

        api_port = int(cfg.get("api_port", 6443))
        health_port = int(cfg.get("health_port", 8081))
        timeout = int(cfg.get("timeout", 5))
        strict = bool(cfg.get("strict", False))
        fail_sev = Severity.ERROR if strict else Severity.WARN

        # backends 자동 탐지
        backends: list[str] = list(cfg.get("backends") or [])
        if not backends:
            for hname in tree.groups.get("kube_control_plane") or []:
                h = tree.hosts.get(hname)
                if h and h.ansible_host:
                    backends.append(h.ansible_host)

        result.findings.append(
            Finding(
                check="haproxy_network",
                severity=Severity.INFO,
                title="HAProxy 네트워크 체크 대상",
                detail=f"vip={vip}, api_port={api_port}, health_port={health_port}, backends={backends}",
            )
        )

        # 1. VIP:api_port
        ok, err = _tcp_check(vip, api_port, timeout)
        if ok:
            result.findings.append(
                Finding(
                    check="haproxy_network",
                    severity=Severity.INFO,
                    title=f"VIP TCP 연결 성공: {vip}:{api_port}",
                )
            )
        else:
            result.findings.append(
                Finding(
                    check="haproxy_network",
                    severity=fail_sev,
                    title=f"VIP TCP 연결 실패: {vip}:{api_port}",
                    detail=err,
                    suggestion=(
                        "신규 설치 전이라면 정상입니다. "
                        "재설치 시나리오라면 HAProxy / Keepalived 동작 여부를 확인하세요."
                    ),
                )
            )

        # 2. VIP:health_port
        ok, err = _tcp_check(vip, health_port, timeout)
        if ok:
            result.findings.append(
                Finding(
                    check="haproxy_network",
                    severity=Severity.INFO,
                    title=f"HAProxy health port 연결 성공: {vip}:{health_port}",
                )
            )
        else:
            result.findings.append(
                Finding(
                    check="haproxy_network",
                    severity=fail_sev,
                    title=f"HAProxy health port 연결 실패: {vip}:{health_port}",
                    detail=err,
                    suggestion="신규 설치 전이라면 정상입니다.",
                )
            )

        # 3. 각 backend:api_port
        if not backends:
            result.findings.append(
                Finding(
                    check="haproxy_network",
                    severity=Severity.INFO,
                    title="backend 노드 없음 — backend TCP 체크 생략",
                )
            )
            return result

        def _probe(ip: str) -> tuple[str, bool, str]:
            reachable, err = _tcp_check(ip, api_port, timeout)
            return ip, reachable, err

        with ThreadPoolExecutor(max_workers=min(len(backends), 8)) as pool:
            futures = [pool.submit(_probe, ip) for ip in backends]
            for fut in as_completed(futures):
                ip, ok, err = fut.result()
                if ok:
                    result.findings.append(
                        Finding(
                            check="haproxy_network",
                            severity=Severity.INFO,
                            title=f"backend 연결 성공: {ip}:{api_port}",
                        )
                    )
                else:
                    result.findings.append(
                        Finding(
                            check="haproxy_network",
                            severity=fail_sev,
                            title=f"backend 연결 실패: {ip}:{api_port}",
                            detail=err,
                            suggestion=(
                                "신규 설치 전이라면 정상입니다. "
                                "노드가 실행 중이고 방화벽이 열려있는지 확인하세요."
                            ),
                        )
                    )

    return result
