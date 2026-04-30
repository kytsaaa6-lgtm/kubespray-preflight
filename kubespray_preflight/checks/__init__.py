"""Preflight check modules."""

from __future__ import annotations

from typing import Callable

from ..models import CheckResult
from . import (
    ansible_static,
    apt_mirror,
    containerd_mirrors,
    custom_diff,
    haproxy_network,
    helm_charts,
    inventory,
    loadbalancer,
    minio,
    netplan,
    network_cidr,
    node_preflight,
    offline_files,
    offline_images,
    proxy,
    runtime,
    target_os,
    variables,
    version_matrix,
    viola_api,
    viola_helm,
)

CheckFunc = Callable[[dict], CheckResult]


REGISTRY: dict[str, CheckFunc] = {
    # ── 정적 분석 (kubespray 트리 파싱) ────────────────────────────
    "inventory":          inventory.run,
    "ansible_static":     ansible_static.run,
    "variables":          variables.run,
    "version_matrix":     version_matrix.run,
    "runtime":            runtime.run,
    "loadbalancer":       loadbalancer.run,
    "netplan":            netplan.run,
    "network_cidr":       network_cidr.run,
    "proxy":              proxy.run,
    "containerd_mirrors": containerd_mirrors.run,
    "custom_diff":        custom_diff.run,
    "target_os":          target_os.run,
    "viola_helm":         viola_helm.run,
    # ── 오프라인 미러 HTTP 체크 ─────────────────────────────────────
    "offline_images":     offline_images.run,
    "offline_files":      offline_files.run,
    # ── 런타임 인프라 연결 체크 (Kubespray Phase 순서) ───────────────
    "haproxy_network":    haproxy_network.run,   # Phase 0: HAProxy VIP / backend TCP
    "apt_mirror":         apt_mirror.run,         # Phase 0,1: APT 미러 패키지 존재
    "node_preflight":     node_preflight.run,     # Phase 1~6: SSH 노드 사전 점검
    "helm_charts":        helm_charts.run,        # Phase 7,9: Helm 차트 저장소 확인
    "minio":              minio.run,              # Phase 9: MinIO 연결/인증/버킷
    "viola_api":          viola_api.run,          # Phase 10: Viola API 콜백 엔드포인트
}


def available_checks() -> list[str]:
    return list(REGISTRY.keys())
