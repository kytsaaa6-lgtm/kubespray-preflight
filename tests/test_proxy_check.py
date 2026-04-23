"""Tests for the proxy preflight check."""

from __future__ import annotations

from pathlib import Path

from kubespray_preflight import kubespray_meta
from kubespray_preflight.checks import proxy as proxy_check
from kubespray_preflight.models import Severity


def _run(root: Path) -> list:
    tree = kubespray_meta.load_tree(root, Path("inventory/mycluster"))
    return proxy_check.run({"tree": tree}).findings


def test_no_proxy_set_skip(kspray_root: Path) -> None:
    """프록시 미설정 → skip 메시지만."""
    findings = _run(kspray_root)
    assert any("생략" in f.title for f in findings)
    errors = [f for f in findings if f.severity == Severity.ERROR]
    assert errors == []


def test_proxy_with_complete_no_proxy(kspray_root: Path) -> None:
    gv = kspray_root / "inventory" / "mycluster" / "group_vars" / "all" / "main.yml"
    gv.write_text(
        "kube_version: v1.29.5\n"
        "container_manager: containerd\n"
        "kube_service_addresses: 10.96.0.0/12\n"
        "kube_pods_subnet: 10.244.0.0/16\n"
        "http_proxy: http://proxy.corp:8080\n"
        "https_proxy: http://proxy.corp:8080\n"
        "no_proxy: '10.0.1.11,10.0.1.12,10.0.1.13,node1,node2,node3,"
        "10.96.0.0/12,10.244.0.0/16,127.0.0.1,localhost'\n"
    )
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR]
    assert errors == [], [f.title for f in errors]


def test_proxy_missing_node_ips(kspray_root: Path) -> None:
    gv = kspray_root / "inventory" / "mycluster" / "group_vars" / "all" / "main.yml"
    gv.write_text(
        "kube_version: v1.29.5\n"
        "container_manager: containerd\n"
        "kube_service_addresses: 10.96.0.0/12\n"
        "kube_pods_subnet: 10.244.0.0/16\n"
        "http_proxy: http://proxy.corp:8080\n"
        "https_proxy: http://proxy.corp:8080\n"
        "no_proxy: '127.0.0.1'\n"
    )
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR]
    assert len(errors) >= 3, "노드 IP no_proxy 누락 에러가 기대보다 적음"
