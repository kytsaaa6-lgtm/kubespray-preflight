"""Verify load_kubespray_defaults handles both naming conventions.

Newer kubespray (>= 2.27) uses ``roles/kubespray_defaults`` (underscore)
with a nested ``defaults/main/*.yml`` directory; older versions used the
hyphen variant.  Both must be picked up.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

from kubespray_preflight import kubespray_meta


def _bare_inventory(root: Path) -> None:
    inv = root / "inventory" / "local"
    inv.mkdir(parents=True)
    (inv / "hosts.ini").write_text(
        "[kube_control_plane]\nn1\n[etcd]\nn1\n[kube_node]\nn1\n"
        "[k8s_cluster:children]\nkube_node\nkube_control_plane\n"
    )


def test_underscore_defaults_with_nested_main(tmp_path: Path) -> None:
    root = tmp_path / "kubespray"
    _bare_inventory(root)
    nested = root / "roles" / "kubespray_defaults" / "defaults" / "main"
    nested.mkdir(parents=True)
    (nested / "download.yml").write_text(
        textwrap.dedent("""\
        kube_version: 1.32.9
        etcd_version: v3.5.13
        """)
    )

    tree = kubespray_meta.load_tree(root, Path("inventory/local"))
    assert (
        tree.defaults.get("kube_version") == 1.32 or tree.defaults.get("kube_version") == "1.32.9"
    )
    assert "etcd_version" in tree.defaults


def test_etcd_defaults_role_picked_up(tmp_path: Path) -> None:
    root = tmp_path / "kubespray"
    _bare_inventory(root)
    p = root / "roles" / "etcd_defaults" / "defaults" / "main"
    p.mkdir(parents=True)
    (p / "main.yml").write_text("etcd_supported_versions: [v3.5.13]\n")

    tree = kubespray_meta.load_tree(root, Path("inventory/local"))
    assert "etcd_supported_versions" in tree.defaults


def test_legacy_hyphen_defaults_still_loaded(tmp_path: Path) -> None:
    root = tmp_path / "kubespray"
    _bare_inventory(root)
    p = root / "roles" / "kubespray-defaults" / "defaults" / "main"
    p.mkdir(parents=True)
    (p / "download.yml").write_text("kube_version: v1.27.0\n")

    tree = kubespray_meta.load_tree(root, Path("inventory/local"))
    assert "kube_version" in tree.defaults
