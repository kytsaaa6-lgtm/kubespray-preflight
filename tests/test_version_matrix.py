"""Tests for the version_matrix preflight check."""

from __future__ import annotations

from pathlib import Path

from kubespray_preflight import kubespray_meta
from kubespray_preflight.checks import version_matrix as vm_check
from kubespray_preflight.models import Severity


def _run(root: Path) -> list:
    tree = kubespray_meta.load_tree(root, Path("inventory/mycluster"))
    return vm_check.run({"tree": tree}).findings


def _write_defaults(root: Path, content: str) -> None:
    p = root / "roles" / "kubespray-defaults" / "defaults" / "main" / "download.yml"
    p.write_text(content)


def test_compatible_versions(kspray_root: Path) -> None:
    _write_defaults(
        kspray_root,
        "etcd_version: v3.5.12\n"
        "containerd_version: 1.7.13\n"
        "kube_image_repo: registry.k8s.io\n"
        "quay_image_repo: quay.io\n"
        "etcd_image_repo: '{{ kube_image_repo }}/etcd'\n"
        "etcd_image_tag: '{{ etcd_version }}'\n"
        "calico_node_image_repo: '{{ quay_image_repo }}/calico/node'\n"
        "calico_node_image_tag: v3.27.0\n"
        "kubeadm_download_url: 'https://dl.k8s.io/release/{{ kube_version }}/bin/linux/amd64/kubeadm'\n",
    )
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR]
    assert errors == [], [f.title for f in errors]


def test_old_containerd_for_130(kspray_root: Path) -> None:
    gv = kspray_root / "inventory" / "mycluster" / "group_vars" / "all" / "main.yml"
    gv.write_text(
        "kube_version: v1.30.0\n"
        "container_manager: containerd\n"
        "kube_service_addresses: 10.96.0.0/12\n"
        "kube_pods_subnet: 10.244.0.0/16\n"
    )
    _write_defaults(
        kspray_root,
        "etcd_version: v3.5.12\n"
        "containerd_version: 1.6.99\n"  # 1.30 에서는 1.7.0 필요
        "kube_image_repo: registry.k8s.io\n"
        "quay_image_repo: quay.io\n"
        "etcd_image_repo: '{{ kube_image_repo }}/etcd'\n"
        "etcd_image_tag: '{{ etcd_version }}'\n"
        "calico_node_image_repo: '{{ quay_image_repo }}/calico/node'\n"
        "calico_node_image_tag: v3.27.0\n"
        "kubeadm_download_url: 'https://dl.k8s.io/bin/linux/amd64/kubeadm'\n",
    )
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR and "containerd" in f.title]
    assert errors
