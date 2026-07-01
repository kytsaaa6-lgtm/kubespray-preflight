"""Tests for the viola_helm preflight check."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from kubespray_preflight import kubespray_meta
from kubespray_preflight.checks import viola_helm
from kubespray_preflight.models import Severity


def _make_viola_tree(tmp_path: Path) -> Path:
    """Build a minimal viola-packaging-shaped tree under ``tmp_path``.

    Layout::

        tmp_path/viola-packaging/
        ├── helm/
        │   ├── istiod/Chart.yaml
        │   ├── gateway/Chart.yaml
        │   └── kiali-server/Chart.yaml
        └── kubespray/2.29.0/999_kubespray/
            ├── inventory/local/{hosts.ini,group_vars/all/all.yml}
            ├── playbooks/cluster.yml
            └── roles/kubernetes-apps/viola_helm/{tasks,templates,defaults}/...
    """
    pkg = tmp_path / "viola-packaging"
    helm = pkg / "helm"
    for chart in ("istiod", "gateway", "kiali-server"):
        d = helm / chart
        d.mkdir(parents=True)
        (d / "Chart.yaml").write_text(f"name: {chart}\nversion: 0.1.0\n")

    root = pkg / "kubespray" / "2.29.0" / "999_kubespray"
    inv = root / "inventory" / "local"
    gv = inv / "group_vars" / "all"
    role = root / "roles" / "kubernetes-apps" / "viola_helm"
    tasks_dir = role / "tasks"
    tpl_dir = role / "templates"
    defaults_dir = role / "defaults"
    pb_dir = root / "playbooks"
    for d in (gv, tasks_dir, tpl_dir, defaults_dir, pb_dir):
        d.mkdir(parents=True)

    (inv / "hosts.ini").write_text(
        textwrap.dedent("""\
        node1 ansible_connection=local

        [kube_control_plane]
        node1
        [etcd]
        node1
        [kube_node]
        node1
        [k8s_cluster:children]
        kube_node
        kube_control_plane
        """)
    )
    (gv / "all.yml").write_text(
        textwrap.dedent("""\
        helm_repo_url: http://nexus.local/repository/viola
        cilium_helm_repo_url: http://nexus.local/repository/viola
        """)
    )
    (defaults_dir / "main.yml").write_text("helm_registry: 10.0.0.1:5000\n")
    (tasks_dir / "main.yml").write_text(
        textwrap.dedent("""\
        ---
        - name: Generate values.yaml files from templates
          template:
            src: "{{ item }}.j2"
            dest: "{{ role_path }}/files/{{ item }}"
          loop:
            - values-istiod.yaml
            - values-gateway.yaml
            - values-kiali.yaml

        - name: Copy values.yaml files to remote server
          copy:
            src: "{{ role_path }}/files/{{ item }}"
            dest: "{{ kube_config_dir }}/{{ item }}"
          loop:
            - values-istiod.yaml
            - values-gateway.yaml
            - values-kiali.yaml

        - name: Install Istiod
          kubernetes.core.helm:
            name: istiod
            chart_ref: viola-helm/istiod
            release_namespace: istio-system
            values_files:
              - "{{ kube_config_dir }}/values-istiod.yaml"
            state: present

        - name: Install Gateway
          kubernetes.core.helm:
            name: istio-gateway
            chart_ref: viola-helm/gateway
            release_namespace: istio-system
            values_files:
              - "{{ kube_config_dir }}/values-gateway.yaml"
            state: present

        - name: Install Kiali
          kubernetes.core.helm:
            name: kiali
            chart_ref: viola-helm/kiali-server
            release_namespace: istio-system
            values_files:
              - "{{ kube_config_dir }}/values-kiali.yaml"
            state: present
        """)
    )
    (tpl_dir / "values-istiod.yaml.j2").write_text("# istiod values\n")
    (tpl_dir / "values-gateway.yaml.j2").write_text("# gw values\n")
    (tpl_dir / "values-kiali.yaml.j2").write_text("# kiali values\n")
    (pb_dir / "cluster.yml").write_text(
        textwrap.dedent("""\
        ---
        - name: Apps
          hosts: kube_control_plane
          roles:
            - { role: kubernetes-apps/viola_helm, tags: viola_helm }
        """)
    )
    return root


def _run(root: Path, cfg: dict | None = None):
    tree = kubespray_meta.load_tree(root, Path("inventory/local"))
    ctx = {"tree": tree, "viola_helm": cfg or {}}
    return viola_helm.run(ctx)


def test_skips_when_role_absent(tmp_path: Path) -> None:
    root = tmp_path / "kubespray"
    inv = root / "inventory" / "sample"
    inv.mkdir(parents=True)
    (inv / "hosts.ini").write_text("[kube_control_plane]\nn1\n[etcd]\nn1\n[kube_node]\nn1\n")
    tree = kubespray_meta.load_tree(root, Path("inventory/sample"))
    result = viola_helm.run({"tree": tree, "viola_helm": {}})
    assert result.skipped is True


def test_clean_tree_no_errors(tmp_path: Path) -> None:
    root = _make_viola_tree(tmp_path)
    cfg = {
        "runtime_provided": [
            "harbor_url",
            "minio_url",
            "minio_accessKey",
            "minio_secretKey",
            "stack_name",
        ],
    }
    result = _run(root, cfg)
    errors = [f for f in result.findings if f.severity in (Severity.ERROR, Severity.CRITICAL)]
    assert errors == [], [f.title for f in errors]


def test_render_copy_drift_detected(tmp_path: Path) -> None:
    root = _make_viola_tree(tmp_path)
    tasks_file = root / "roles/kubernetes-apps/viola_helm/tasks/main.yml"
    text = tasks_file.read_text()
    text = text.replace(
        "- values-kiali.yaml\n\n- name: Install Istiod", "- name: Install Istiod", 1
    )
    tasks_file.write_text(text)
    cfg = {
        "runtime_provided": [
            "harbor_url",
            "minio_url",
            "minio_accessKey",
            "minio_secretKey",
            "stack_name",
        ],
    }
    result = _run(root, cfg)
    drift = [f for f in result.findings if "복사되지 않" in f.title or "render 되지 않" in f.title]
    assert drift, "render/copy 루프 drift 가 감지되지 않음"


def test_chart_ref_missing_in_helm_dir(tmp_path: Path) -> None:
    root = _make_viola_tree(tmp_path)
    tasks_file = root / "roles/kubernetes-apps/viola_helm/tasks/main.yml"
    text = tasks_file.read_text().replace(
        "chart_ref: viola-helm/kiali-server",
        "chart_ref: viola-helm/kiali-typo",
    )
    tasks_file.write_text(text)
    cfg = {
        "runtime_provided": [
            "harbor_url",
            "minio_url",
            "minio_accessKey",
            "minio_secretKey",
            "stack_name",
        ],
    }
    result = _run(root, cfg)
    missing = [f for f in result.findings if "kiali-typo" in f.title]
    assert missing, "chart_ref 오타에 대한 ERROR 가 없음"


def test_required_runtime_var_missing(tmp_path: Path) -> None:
    root = _make_viola_tree(tmp_path)
    result = _run(root, {})
    titles = [f.title for f in result.findings if f.severity == Severity.ERROR]
    assert any("harbor_url" in t for t in titles)
    assert any("minio_url" in t for t in titles)


def test_template_file_missing(tmp_path: Path) -> None:
    root = _make_viola_tree(tmp_path)
    (root / "roles/kubernetes-apps/viola_helm/templates/values-kiali.yaml.j2").unlink()
    cfg = {
        "runtime_provided": [
            "harbor_url",
            "minio_url",
            "minio_accessKey",
            "minio_secretKey",
            "stack_name",
        ],
    }
    result = _run(root, cfg)
    missing = [f for f in result.findings if "템플릿 누락" in f.title and "kiali" in f.title]
    assert missing, "템플릿 누락이 감지되지 않음"


def test_role_not_wired_into_cluster_yml(tmp_path: Path) -> None:
    root = _make_viola_tree(tmp_path)
    pb = root / "playbooks/cluster.yml"
    pb.write_text("---\n- name: empty\n  hosts: localhost\n")
    cfg = {
        "runtime_provided": [
            "harbor_url",
            "minio_url",
            "minio_accessKey",
            "minio_secretKey",
            "stack_name",
        ],
    }
    result = _run(root, cfg)
    miss = [f for f in result.findings if "와이어업" in f.title or "참조를 찾지 못함" in f.title]
    assert any("찾지 못함" in f.title for f in miss)
