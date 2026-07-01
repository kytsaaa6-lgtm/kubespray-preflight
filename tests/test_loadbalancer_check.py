"""Tests for the loadbalancer mode check."""

from __future__ import annotations

from pathlib import Path

from kubespray_preflight import kubespray_meta
from kubespray_preflight.checks import loadbalancer as lb_check
from kubespray_preflight.checks.loadbalancer import _detect_modes
from kubespray_preflight.models import Severity


def _run(root: Path) -> list:
    tree = kubespray_meta.load_tree(root, Path("inventory/mycluster"))
    return lb_check.run({"tree": tree}).findings


def _gv(root: Path) -> Path:
    return root / "inventory" / "mycluster" / "group_vars" / "all" / "main.yml"


def _append_gv(root: Path, extra: str) -> None:
    gv = _gv(root)
    gv.write_text(gv.read_text() + extra)


def test_detect_modes_default_is_direct() -> None:
    modes = _detect_modes({}, tree=None)  # type: ignore[arg-type]
    assert modes["localhost_lb"] is False
    assert modes["uses_vip"] is False


def test_clean_tree_reports_default_mode(kspray_root: Path) -> None:
    findings = _run(kspray_root)
    assert any("default(direct)" in f.title for f in findings)
    assert [f for f in findings if f.severity == Severity.ERROR] == []


def test_vip_colliding_with_host_ip_is_error(kspray_root: Path) -> None:
    # node1 = 10.0.1.11 (conftest). VIP 가 호스트 IP 와 겹치면 ERROR.
    _append_gv(kspray_root, "apiserver_vip: 10.0.1.11\n")
    findings = _run(kspray_root)
    errors = [f for f in findings if f.severity == Severity.ERROR and "10.0.1.11" in f.title]
    assert errors, [f.title for f in findings]


def test_localhost_and_external_conflict_warns(kspray_root: Path) -> None:
    _append_gv(
        kspray_root,
        "loadbalancer_apiserver_localhost: true\n"
        "apiserver_loadbalancer_domain_name: lb.example.com\n",
    )
    findings = _run(kspray_root)
    warns = [f for f in findings if f.severity == Severity.WARN]
    assert any("동시" in f.title for f in warns), [f.title for f in warns]
