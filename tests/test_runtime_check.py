"""Tests for the runtime preflight check."""

from __future__ import annotations

from pathlib import Path

from kubespray_preflight import kubespray_meta
from kubespray_preflight.checks import runtime as runtime_check
from kubespray_preflight.models import Severity


def _run(root: Path) -> list:
    tree = kubespray_meta.load_tree(root, Path("inventory/mycluster"))
    return runtime_check.run({"tree": tree}).findings


def _write_gv(root: Path, content: str) -> None:
    gv = root / "inventory" / "mycluster" / "group_vars" / "all" / "main.yml"
    gv.write_text(content)


def test_clean_runtime(kspray_root: Path) -> None:
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR]
    assert errors == [], [f.title for f in errors]


def test_wrong_cri_socket(kspray_root: Path) -> None:
    _write_gv(
        kspray_root,
        "kube_version: v1.29.5\n"
        "container_manager: containerd\n"
        "cri_socket: /var/run/crio/crio.sock\n",
    )
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR and "cri_socket" in f.title]
    assert errors


def test_cgroup_mismatch(kspray_root: Path) -> None:
    _write_gv(
        kspray_root,
        "kube_version: v1.29.5\n"
        "container_manager: containerd\n"
        "containerd_use_systemd_cgroup: true\n"
        "kubelet_cgroup_driver: cgroupfs\n",
    )
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR and "cgroup" in f.title]
    assert errors


def test_docker_deprecated_warning(kspray_root: Path) -> None:
    _write_gv(
        kspray_root,
        "kube_version: v1.29.5\n"
        "container_manager: docker\n",
    )
    findings = _run(kspray_root)
    warns = [f for f in findings if f.severity == Severity.WARN and "deprecated" in f.title]
    assert warns
