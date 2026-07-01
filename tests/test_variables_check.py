"""Tests for the variables cross-reference check."""

from __future__ import annotations

from pathlib import Path

from kubespray_preflight import kubespray_meta
from kubespray_preflight.checks import variables as variables_check
from kubespray_preflight.models import Severity


def _run(root: Path) -> list:
    tree = kubespray_meta.load_tree(root, Path("inventory/mycluster"))
    return variables_check.run({"tree": tree}).findings


def _add_task(root: Path, rel: str, body: str) -> None:
    path = root / "roles" / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)


def test_clean_tree_has_no_undefined(kspray_root: Path) -> None:
    findings = _run(kspray_root)
    undefined = [f for f in findings if "정의되지 않은 변수" in f.title]
    assert undefined == [], [f.title for f in undefined]


def test_undefined_versionish_var_is_error(kspray_root: Path) -> None:
    _add_task(
        kspray_root,
        "myrole/tasks/main.yml",
        "- name: pull image\n  command: echo {{ mystery_image_tag }}\n",
    )
    findings = _run(kspray_root)
    errors = [
        f for f in findings if f.severity == Severity.ERROR and "mystery_image_tag" in f.title
    ]
    assert errors, [f.title for f in findings]


def test_set_fact_var_is_considered_defined(kspray_root: Path) -> None:
    # set_fact 로 정의한 변수는 미정의로 잡히면 안 된다.
    _add_task(
        kspray_root,
        "myrole/tasks/main.yml",
        "- name: define\n"
        "  set_fact:\n"
        "    my_runtime_value: hello\n"
        "- name: use\n"
        "  command: echo {{ my_runtime_value }}\n",
    )
    findings = _run(kspray_root)
    assert not any("my_runtime_value" in f.title for f in findings)
