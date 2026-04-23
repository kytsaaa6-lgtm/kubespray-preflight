"""Tests for the inventory preflight check."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from kubespray_preflight import kubespray_meta
from kubespray_preflight.checks import inventory as inv_check
from kubespray_preflight.models import Severity


def _run(root: Path, inv_rel: str = "inventory/mycluster") -> list:
    tree = kubespray_meta.load_tree(root, Path(inv_rel))
    result = inv_check.run({"tree": tree})
    return result.findings


def test_clean_inventory_no_errors(kspray_root: Path) -> None:
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity in (Severity.ERROR, Severity.CRITICAL)]
    assert errors == [], [f.title for f in errors]


def test_rfc1123_violation(kspray_root: Path) -> None:
    inv = kspray_root / "inventory" / "mycluster" / "inventory.ini"
    inv.write_text(
        textwrap.dedent("""\
        [all]
        node_1 ansible_host=10.0.1.11
        node-2 ansible_host=10.0.1.12
        node3 ansible_host=10.0.1.13

        [kube_control_plane]
        node_1
        node-2
        node3

        [kube_node]
        node_1
        node-2
        node3

        [etcd]
        node_1
        node-2
        node3
        """)
    )
    findings = _run(kspray_root)
    rfc_errors = [f for f in findings if "RFC 1123" in f.title]
    # node_1 has underscore — should fail; node-2 and node3 are fine
    assert any("node_1" in f.title for f in rfc_errors)
    assert not any("node-2" in f.title for f in rfc_errors)
    assert not any("node3" in f.title for f in rfc_errors)


def test_even_etcd_warning(kspray_root: Path) -> None:
    inv = kspray_root / "inventory" / "mycluster" / "inventory.ini"
    inv.write_text(
        textwrap.dedent("""\
        [all]
        node1 ansible_host=10.0.1.11
        node2 ansible_host=10.0.1.12

        [kube_control_plane]
        node1
        node2

        [kube_node]
        node1
        node2

        [etcd]
        node1
        node2
        """)
    )
    findings = _run(kspray_root)
    warns = [f for f in findings if f.severity == Severity.WARN and "짝수" in f.title]
    assert warns, "짝수 etcd 경고가 없음"


def test_vip_collision_with_host_ip(kspray_root: Path) -> None:
    gv = kspray_root / "inventory" / "mycluster" / "group_vars" / "all" / "main.yml"
    original = gv.read_text()
    gv.write_text(original + "\napiserver_vip: 10.0.1.11\n")

    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR and "apiserver_vip" in f.title]
    assert errors, "VIP 충돌 에러가 없음"


def test_missing_required_group(kspray_root: Path) -> None:
    inv = kspray_root / "inventory" / "mycluster" / "inventory.ini"
    inv.write_text(
        textwrap.dedent("""\
        [all]
        node1 ansible_host=10.0.1.11

        [kube_control_plane]
        node1

        [kube_node]
        node1
        """)
    )
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR and "etcd" in f.title]
    assert errors, "etcd 그룹 누락 에러가 없음"
