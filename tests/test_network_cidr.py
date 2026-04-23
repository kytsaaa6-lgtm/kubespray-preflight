"""Tests for the network_cidr preflight check."""

from __future__ import annotations

from pathlib import Path

from kubespray_preflight import kubespray_meta
from kubespray_preflight.checks import network_cidr as nc_check
from kubespray_preflight.models import Severity


def _run(root: Path) -> list:
    tree = kubespray_meta.load_tree(root, Path("inventory/mycluster"))
    return nc_check.run({"tree": tree}).findings


def test_clean_cidr_no_errors(kspray_root: Path) -> None:
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR]
    assert errors == [], [f.title for f in errors]


def test_node_ip_inside_service_cidr(kspray_root: Path) -> None:
    gv = kspray_root / "inventory" / "mycluster" / "group_vars" / "all" / "main.yml"
    gv.write_text(
        "kube_version: v1.29.5\n"
        "container_manager: containerd\n"
        "kube_service_addresses: 10.0.1.0/24\n"   # 노드 IPs 가 이 안에 있음
        "kube_pods_subnet: 10.244.0.0/16\n"
    )
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR and "cluster CIDR" in f.title]
    assert len(errors) >= 3, f"노드 IP 충돌 에러 기대 3개 이상, 실제: {[f.title for f in errors]}"


def test_service_pod_overlap(kspray_root: Path) -> None:
    gv = kspray_root / "inventory" / "mycluster" / "group_vars" / "all" / "main.yml"
    gv.write_text(
        "kube_version: v1.29.5\n"
        "container_manager: containerd\n"
        "kube_service_addresses: 10.244.0.0/16\n"  # pod 과 동일
        "kube_pods_subnet: 10.244.0.0/16\n"
    )
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR and "겹침" in f.title]
    assert errors, "service/pod CIDR 겹침 에러가 없음"
