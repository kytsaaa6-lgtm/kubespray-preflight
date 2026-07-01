"""Tests for the target_os check.

The SSH-driven ``run()`` is covered only for its skip path (no targets);
the interesting logic lives in the pure ``_eval`` helper, which turns a
dict of raw command outputs into findings without touching the network.
"""

from __future__ import annotations

from kubespray_preflight.checks import target_os
from kubespray_preflight.models import Severity


def _titles(findings: list, sev: Severity | None = None) -> list[str]:
    return [f.title for f in findings if sev is None or f.severity == sev]


def _healthy_results() -> dict[str, str]:
    """A node that passes every check (used as the baseline)."""
    return {
        "swap": "",
        "selinux": "Disabled",
        "firewalld": "inactive",
        "ufw": "NotInstalled",
        "ip_forward": "1",
        "bridge_nf": "1",
        "br_netfilter": "br_netfilter 32768 1 br_netfilter",
        "overlay": "overlay 155648 0",
        "disk_root": "42% on /",
        "disk_var": "50% on /var",
        "containerd": "active",
        "kernel": "5.15.0-91-generic",
    }


def test_eval_healthy_only_info() -> None:
    findings = target_os._eval("node1", _healthy_results())
    assert _titles(findings, Severity.ERROR) == []
    assert _titles(findings, Severity.WARN) == []
    # 항상 마지막에 정보성 finding 1개는 붙는다.
    assert any(f.severity == Severity.INFO for f in findings)


def test_eval_swap_active_is_error() -> None:
    res = _healthy_results()
    res["swap"] = "/dev/dm-1 partition 4G 0 -2"
    errors = _titles(target_os._eval("node1", res), Severity.ERROR)
    assert any("swap" in t for t in errors)


def test_eval_ip_forward_disabled_is_error() -> None:
    res = _healthy_results()
    res["ip_forward"] = "0"
    errors = _titles(target_os._eval("node1", res), Severity.ERROR)
    assert any("ip_forward" in t for t in errors)


def test_eval_selinux_enforcing_and_firewalld_warn() -> None:
    res = _healthy_results()
    res["selinux"] = "Enforcing"
    res["firewalld"] = "active"
    warns = _titles(target_os._eval("node1", res), Severity.WARN)
    assert any("SELinux" in t for t in warns)
    assert any("firewalld" in t for t in warns)


def test_eval_br_netfilter_missing_warn() -> None:
    res = _healthy_results()
    res["br_netfilter"] = "NotLoaded"
    warns = _titles(target_os._eval("node1", res), Severity.WARN)
    assert any("br_netfilter" in t for t in warns)


def test_eval_disk_thresholds() -> None:
    # 85~94% -> WARN, 95%+ -> ERROR
    warn_res = _healthy_results()
    warn_res["disk_root"] = "90% on /"
    assert _titles(target_os._eval("n", warn_res), Severity.WARN)

    err_res = _healthy_results()
    err_res["disk_root"] = "97% on /"
    assert _titles(target_os._eval("n", err_res), Severity.ERROR)


def test_eval_ufw_active_warn() -> None:
    res = _healthy_results()
    res["ufw"] = "Status: active"
    warns = _titles(target_os._eval("node1", res), Severity.WARN)
    assert any("ufw" in t for t in warns)


def test_run_without_targets_skips() -> None:
    result = target_os.run({"ssh_targets": []})
    assert result.skipped is True
