"""Shared fixtures for kubespray-preflight tests."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest


@pytest.fixture()
def kspray_root(tmp_path: Path) -> Path:
    """Minimal kubespray directory layout used by most tests."""
    root = tmp_path / "kubespray"
    inv = root / "inventory" / "mycluster"
    gv_all = inv / "group_vars" / "all"
    defaults = root / "roles" / "kubespray-defaults" / "defaults" / "main"
    meta = root / "meta"

    for d in (gv_all, defaults, meta):
        d.mkdir(parents=True)

    # VERSION
    (root / "VERSION").write_text("v2.24.0-test\n")

    # requires_ansible
    (meta / "runtime.yml").write_text("requires_ansible: '>=2.14'\n")

    # inventory
    (inv / "inventory.ini").write_text(
        textwrap.dedent("""\
        [all]
        node1 ansible_host=10.0.1.11 ansible_user=ubuntu
        node2 ansible_host=10.0.1.12 ansible_user=ubuntu
        node3 ansible_host=10.0.1.13 ansible_user=ubuntu

        [kube_control_plane]
        node1
        node2
        node3

        [kube_node]
        node1
        node2
        node3

        [etcd]
        node1
        node2
        node3

        [k8s_cluster:children]
        kube_control_plane
        kube_node
        """)
    )

    # group_vars/all/main.yml
    (gv_all / "main.yml").write_text(
        textwrap.dedent("""\
        kube_version: v1.29.5
        container_manager: containerd
        kube_service_addresses: 10.96.0.0/12
        kube_pods_subnet: 10.244.0.0/16
        """)
    )

    # defaults/main/download.yml
    (defaults / "download.yml").write_text(
        textwrap.dedent("""\
        etcd_version: v3.5.12
        containerd_version: 1.7.13
        kube_image_repo: registry.k8s.io
        quay_image_repo: quay.io
        etcd_image_repo: "{{ kube_image_repo }}/etcd"
        etcd_image_tag: "{{ etcd_version }}"
        calico_node_image_repo: "{{ quay_image_repo }}/calico/node"
        calico_node_image_tag: v3.27.0
        kubeadm_download_url: "https://dl.k8s.io/release/{{ kube_version }}/bin/linux/amd64/kubeadm"
        """)
    )

    return root
