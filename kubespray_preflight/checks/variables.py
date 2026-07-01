"""Variable cross-reference check.

Scans `roles/**/tasks/*.yml` for ``{{ var }}`` references and checks each one
against the merged variable context. We collect the *real* set_fact /
register / vars / vars_files keys (not every YAML key), greatly reducing
false negatives compared to a naïve scan.

Heuristic, not perfect: complex Jinja with filters or attribute access
is allowed (we only check the leftmost identifier). Loop and ansible_*
variables are whitelisted.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from ..kubespray_meta import KubesprayTree
from ..models import CheckResult, Finding, Severity
from ._util import timed

JINJA = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)")
LOOP_VARS = {
    "item",
    "ansible_facts",
    "ansible_play_hosts",
    "ansible_play_batch",
    "groups",
    "hostvars",
    "inventory_hostname",
    "inventory_hostname_short",
    "play_hosts",
    "ansible_user",
    "ansible_host",
    "ansible_port",
    "ansible_distribution",
    "ansible_distribution_version",
    "ansible_distribution_major_version",
    "ansible_distribution_release",
    "ansible_os_family",
    "ansible_architecture",
    "ansible_default_ipv4",
    "ansible_default_ipv6",
    "ansible_kernel",
    "ansible_hostname",
    "ansible_fqdn",
    "ansible_pkg_mgr",
    "ansible_machine",
    "true",
    "false",
    "none",
    "loop",
    "lookup",
    "lookup_vars",
    "playbook_dir",
    "role_path",
    "role_name",
    "role_names",
    "ansible_loop",
    "ansible_index",
    "ansible_search_path",
}


def _extract_real_vars(path: Path) -> set[str]:
    """Parse a YAML file and harvest the *actually-defined* variable names.

    Sources:
    * top-level ``vars:`` mapping in any task/play
    * ``set_fact:`` mapping keys
    * ``register:`` values
    * ``loop_var`` from ``loop_control``
    """
    out: set[str] = set()
    try:
        docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8", errors="replace")))
    except Exception:
        return out

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            sf = node.get("set_fact") or node.get("ansible.builtin.set_fact")
            if isinstance(sf, dict):
                out.update(k for k in sf.keys() if isinstance(k, str) and k != "cacheable")
            v = node.get("vars")
            if isinstance(v, dict):
                out.update(k for k in v.keys() if isinstance(k, str))
            reg = node.get("register")
            if isinstance(reg, str):
                out.add(reg)
            lc = node.get("loop_control")
            if isinstance(lc, dict) and isinstance(lc.get("loop_var"), str):
                out.add(lc["loop_var"])
            for v2 in node.values():
                walk(v2)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for d in docs:
        walk(d)
    return out


def _collect_vars_files(path: Path) -> set[str]:
    """If a task/play uses include_vars / vars_files, harvest the keys
    from those YAML files (one level deep, no recursion into Jinja paths)."""
    out: set[str] = set()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
        docs = list(yaml.safe_load_all(text))
    except Exception:
        return out

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key in ("include_vars", "ansible.builtin.include_vars"):
                target = node.get(key)
                if isinstance(target, str) and not target.startswith("{{"):
                    candidate = (path.parent / target).resolve()
                    if candidate.exists():
                        try:
                            data = yaml.safe_load(candidate.read_text(encoding="utf-8"))
                            if isinstance(data, dict):
                                out.update(k for k in data.keys() if isinstance(k, str))
                        except Exception:
                            pass
            vf = node.get("vars_files")
            if isinstance(vf, list):
                for item in vf:
                    if isinstance(item, str) and not item.startswith("{{"):
                        cand = (path.parent / item).resolve()
                        if cand.exists():
                            try:
                                data = yaml.safe_load(cand.read_text(encoding="utf-8"))
                                if isinstance(data, dict):
                                    out.update(k for k in data.keys() if isinstance(k, str))
                            except Exception:
                                pass
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for d in docs:
        walk(d)
    return out


def run(ctx: dict) -> CheckResult:
    tree: KubesprayTree = ctx["tree"]
    with timed("variables") as result:
        merged_keys = set(tree.all_vars().keys())
        roles_dir = tree.root / "roles"
        playbooks_dir = tree.root

        defined: set[str] = set(merged_keys)
        defined.update(LOOP_VARS)

        scan_dirs: list[Path] = []
        if roles_dir.exists():
            scan_dirs.append(roles_dir)
        scan_dirs.extend(
            p for p in [playbooks_dir / "playbooks", playbooks_dir / "playbook"] if p.exists()
        )

        scanned = 0
        for sd in scan_dirs:
            for path in sd.rglob("*.y*ml"):
                scanned += 1
                defined.update(_extract_real_vars(path))
                defined.update(_collect_vars_files(path))

        # 추가로 roles/*/vars/*.yml 자체 키도 정의된 것으로 인정
        if roles_dir.exists():
            for vars_file in roles_dir.rglob("vars/*.y*ml"):
                try:
                    data = yaml.safe_load(vars_file.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        defined.update(k for k in data if isinstance(k, str))
                except Exception:
                    pass

        undefined: dict[str, list[str]] = {}
        for sd in scan_dirs:
            for path in sd.rglob("*.y*ml"):
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except Exception:
                    continue
                for ref in set(JINJA.findall(text)):
                    if ref in defined:
                        continue
                    if ref.startswith("ansible_"):
                        continue
                    undefined.setdefault(ref, []).append(str(path.relative_to(tree.root)))

        result.findings.append(
            Finding(
                check="variables",
                severity=Severity.INFO,
                title=f"role/playbook 파일 {scanned}개 스캔",
                detail=f"merged vars={len(merged_keys)}, +set_fact/vars/register 포함 총 {len(defined)}",
            )
        )

        for var, files in sorted(undefined.items()):
            sev = Severity.WARN
            if (
                var.endswith("_image_repo")
                or var.endswith("_image_tag")
                or var.endswith("_version")
                or var.endswith("_url")
            ):
                sev = Severity.ERROR
            result.findings.append(
                Finding(
                    check="variables",
                    severity=sev,
                    title=f"정의되지 않은 변수 의심: {var}",
                    detail="referenced in:\n  - " + "\n  - ".join(files[:5]),
                    suggestion="group_vars 에 정의했는지, 패치로 변수 이름이 바뀌지 않았는지 확인하세요.",
                )
            )
    return result
