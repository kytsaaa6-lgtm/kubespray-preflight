"""Tests for the containerd_mirrors preflight check."""

from __future__ import annotations

from pathlib import Path

from kubespray_preflight import kubespray_meta
from kubespray_preflight.checks import containerd_mirrors as cm_check
from kubespray_preflight.models import Severity


def _run(root: Path) -> list:
    tree = kubespray_meta.load_tree(root, Path("inventory/mycluster"))
    return cm_check.run({"tree": tree}).findings


def _write_gv(root: Path, content: str) -> None:
    gv = root / "inventory" / "mycluster" / "group_vars" / "all" / "main.yml"
    gv.write_text(content)


def test_all_hosts_covered(kspray_root: Path) -> None:
    _write_gv(
        kspray_root,
        "kube_version: v1.29.5\n"
        "container_manager: containerd\n"
        "kube_service_addresses: 10.96.0.0/12\n"
        "kube_pods_subnet: 10.244.0.0/16\n"
        "containerd_registries_mirrors:\n"
        "  - prefix: registry.k8s.io\n"
        "    mirrors:\n"
        "      - host: https://registry.internal\n"
        "  - prefix: quay.io\n"
        "    mirrors:\n"
        "      - host: https://registry.internal\n",
    )
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR]
    assert errors == [], [f.title for f in errors]


def test_missing_mirror_for_quay(kspray_root: Path) -> None:
    _write_gv(
        kspray_root,
        "kube_version: v1.29.5\n"
        "container_manager: containerd\n"
        "kube_service_addresses: 10.96.0.0/12\n"
        "kube_pods_subnet: 10.244.0.0/16\n"
        "containerd_registries_mirrors:\n"
        "  - prefix: registry.k8s.io\n"
        "    mirrors:\n"
        "      - host: https://registry.internal\n",
    )
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR and "quay.io" in f.title]
    assert errors


def test_wildcard_covers_all(kspray_root: Path) -> None:
    _write_gv(
        kspray_root,
        "kube_version: v1.29.5\n"
        "container_manager: containerd\n"
        "kube_service_addresses: 10.96.0.0/12\n"
        "kube_pods_subnet: 10.244.0.0/16\n"
        "containerd_registries:\n"
        "  '*': https://registry.internal\n",
    )
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR]
    assert errors == [], [f.title for f in errors]
