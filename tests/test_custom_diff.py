"""Tests for the custom_diff check."""

from __future__ import annotations

from pathlib import Path

from kubespray_preflight import kubespray_meta
from kubespray_preflight.checks import custom_diff
from kubespray_preflight.models import Severity


def _tree(root: Path):
    return kubespray_meta.load_tree(root, Path("inventory/mycluster"))


def test_skips_without_ref(kspray_root: Path) -> None:
    result = custom_diff.run({"tree": _tree(kspray_root), "upstream": {}})
    assert result.skipped is True


def test_non_git_tree_warns(kspray_root: Path) -> None:
    # tmp_path 트리는 git 저장소가 아니므로(또는 git 미설치) WARN 이어야 한다.
    result = custom_diff.run({"tree": _tree(kspray_root), "upstream": {"ref": "v2.24.0"}})
    assert result.skipped is False
    assert any(f.severity == Severity.WARN for f in result.findings)
