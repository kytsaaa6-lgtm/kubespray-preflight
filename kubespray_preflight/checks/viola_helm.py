"""viola-packaging ``viola_helm`` role validation.

The viola-packaging repository ships a custom ``roles/kubernetes-apps/viola_helm``
role that:

* renders ``values-*.yaml.j2`` templates,
* copies them to ``{{ kube_config_dir }}`` on the control-plane node,
* installs/upgrades a fixed set of Helm charts via ``kubernetes.core.helm``
  with chart refs of the form ``viola-helm/<name>``,
* applies extra YAML manifests (helm-repository, nexus-repository,
  prometheus-rule, backupStorageLocation) via ``kubectl apply``,
* creates a MinIO bucket and registers the Velero BackupStorageLocation.

A single mistake in this role costs hours of cluster install time. This check
catches the typical ones **without running ansible**:

1. **Chart ref ↔ Helm chart folder mismatch** — every ``chart_ref:
   viola-helm/<name>`` referenced from ``tasks/main.yml`` must have a
   matching ``helm/<name>/Chart.yaml`` in the viola-packaging tree (when the
   packaging root is given or auto-detected).
2. **Template/copy loop drift** — the role renders templates in one ``loop:``
   and copies them in another. Any item present in only one of the two loops
   is a silent regression. (AGENTS.md collaboration rule.)
3. **Missing Jinja templates** — every entry of the render loop must have a
   matching ``templates/<name>.j2`` file.
4. **Missing values_files target** — every ``values_files:`` entry must
   point to a file that the copy loop will actually deliver to the node.
5. **Required runtime variables undefined** — ``helm_repo_url``,
   ``harbor_url``, ``minio_url``, ``minio_accessKey``, ``minio_secretKey``,
   ``stack_name``, ``cilium_helm_repo_url`` must be sourced from group_vars
   or marked as runtime-injected in the user's preflight config.
6. **viola_helm play missing in cluster.yml** — the role must be wired into
   ``playbooks/cluster.yml`` (or ``cluster.yml``) somewhere, otherwise it
   silently never runs.

If the role is not present in the parsed kubespray tree (i.e. user is
running preflight against a stock kubespray), the check skips itself.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from ..kubespray_meta import KubesprayTree
from ..models import CheckResult, Finding, Severity
from ._util import timed

ROLE_REL = Path("roles/kubernetes-apps/viola_helm")

# Default required runtime vars. Users can override via config.
DEFAULT_REQUIRED_RUNTIME_VARS = [
    "helm_repo_url",
    "harbor_url",
    "minio_url",
    "minio_accessKey",
    "minio_secretKey",
    "stack_name",
    "cilium_helm_repo_url",
]

# chart_ref: viola-helm/<name>   →   helm/<name> in packaging root
CHART_REF_RE = re.compile(r"chart_ref:\s*['\"]?viola-helm/([A-Za-z0-9_.-]+)['\"]?")


def _safe_load_all(path: Path) -> list[Any]:
    try:
        return list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
    except Exception:
        return []


def _walk(node: Any):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, list):
        for item in node:
            yield from _walk(item)


def _extract_loop_strings(loop_value: Any) -> list[str]:
    """A ``loop:`` may be a list of plain strings or a list of dicts.

    For dicts we look at common fields (``name``, ``src``, ``file``) but the
    viola_helm role uses plain string lists, so this is mostly a safety net.
    """
    out: list[str] = []
    if not isinstance(loop_value, list):
        return out
    for item in loop_value:
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, dict):
            for key in ("name", "src", "file", "item"):
                if isinstance(item.get(key), str):
                    out.append(item[key])
                    break
    return out


def _detect_packaging_root(kubespray_root: Path) -> Path | None:
    """Walk up looking for a sibling ``helm/`` folder that contains chart
    sub-folders with a ``Chart.yaml``. Returns the parent of that ``helm/``.
    """
    cur = kubespray_root.resolve()
    for _ in range(6):  # don't climb forever
        helm_dir = cur / "helm"
        if helm_dir.is_dir() and any(
            (p / "Chart.yaml").exists() for p in helm_dir.iterdir() if p.is_dir()
        ):
            return cur
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


def _scan_cluster_playbooks_for_role(root: Path) -> list[str]:
    hits: list[str] = []
    for rel in ("cluster.yml", "playbooks/cluster.yml"):
        p = root / rel
        if not p.exists():
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        if "viola_helm" in text:
            hits.append(rel)
    return hits


def run(ctx: dict) -> CheckResult:
    tree: KubesprayTree = ctx["tree"]
    cfg: dict = ctx.get("viola_helm") or {}

    with timed("viola_helm") as result:
        role_dir = tree.root / ROLE_REL
        if not role_dir.exists():
            result.skipped = True
            result.skip_reason = "viola_helm role not present (stock kubespray)"
            result.findings.append(
                Finding(
                    check="viola_helm",
                    severity=Severity.INFO,
                    title="skip: viola_helm role not present",
                    detail=f"expected at {ROLE_REL}/ — kubespray tree appears stock",
                )
            )
            return result

        # ----- 1. Parse role tasks/main.yml -----------------------------------
        tasks_file = role_dir / "tasks" / "main.yml"
        if not tasks_file.exists():
            result.findings.append(
                Finding(
                    check="viola_helm",
                    severity=Severity.ERROR,
                    title="role 의 tasks/main.yml 누락",
                    location=str(tasks_file),
                )
            )
            return result

        docs = _safe_load_all(tasks_file)
        tasks: list[dict] = []
        for d in docs:
            if isinstance(d, list):
                tasks.extend(t for t in d if isinstance(t, dict))

        # Collect template-render loops and copy loops.
        render_loops: list[list[str]] = []
        copy_loops: list[list[str]] = []
        helm_chart_refs: list[tuple[str, list[str]]] = []  # (chart, values_files)

        for t in tasks:
            mod = (
                "template" in t or "ansible.builtin.template" in t,
                "copy" in t or "ansible.builtin.copy" in t,
                "kubernetes.core.helm" in t,
            )
            tpl, cpy, helm = mod
            loop_val = t.get("loop")
            if tpl and loop_val is not None:
                render_loops.append(_extract_loop_strings(loop_val))
            if cpy and loop_val is not None:
                copy_loops.append(_extract_loop_strings(loop_val))
            if helm:
                spec = t.get("kubernetes.core.helm") or {}
                if isinstance(spec, dict):
                    chart_ref = spec.get("chart_ref")
                    values_files = spec.get("values_files") or []
                    if isinstance(chart_ref, str) and isinstance(values_files, list):
                        helm_chart_refs.append(
                            (
                                chart_ref,
                                [v for v in values_files if isinstance(v, str)],
                            )
                        )

        # Build the canonical chart-ref list from the YAML-parsed tasks
        # (so that commented-out tasks are properly ignored). Fall back to a
        # regex scan only when the YAML parse produced nothing — that way
        # weirdly-shaped roles still get partial coverage.
        chart_names: list[str] = []
        for chart_ref, _ in helm_chart_refs:
            m = re.match(r"viola-helm/([A-Za-z0-9_.-]+)$", chart_ref)
            if m:
                chart_names.append(m.group(1))
        if not chart_names:
            text = tasks_file.read_text(encoding="utf-8", errors="replace")
            chart_names = CHART_REF_RE.findall(text)
        chart_refs_from_text: list[str] = list(dict.fromkeys(chart_names))

        result.findings.append(
            Finding(
                check="viola_helm",
                severity=Severity.INFO,
                title="viola_helm 스캔 결과",
                detail=(
                    f"render_loops={len(render_loops)}, copy_loops={len(copy_loops)}, "
                    f"helm_releases={len(helm_chart_refs)}, charts={chart_refs_from_text}"
                ),
            )
        )

        # ----- 2. Render-loop ↔ copy-loop drift -------------------------------
        all_render = {item for loop in render_loops for item in loop}
        all_copy = {item for loop in copy_loops for item in loop}
        only_render = sorted(all_render - all_copy)
        only_copy = sorted(all_copy - all_render)
        if only_render:
            result.findings.append(
                Finding(
                    check="viola_helm",
                    severity=Severity.ERROR,
                    title="render 후 control-plane 으로 복사되지 않는 파일",
                    detail=", ".join(only_render),
                    location=str(tasks_file),
                    suggestion="tasks/main.yml 의 'Copy values.yaml files to remote server' 루프에 누락 항목 추가.",
                )
            )
        if only_copy:
            result.findings.append(
                Finding(
                    check="viola_helm",
                    severity=Severity.ERROR,
                    title="복사는 되지만 render 되지 않는 파일",
                    detail=", ".join(only_copy),
                    location=str(tasks_file),
                    suggestion="render 루프에 누락된 항목을 추가하거나 copy 루프에서 제거.",
                )
            )

        # ----- 3. Template files actually exist -------------------------------
        templates_dir = role_dir / "templates"
        if templates_dir.exists():
            for item in sorted(all_render):
                jinja = templates_dir / f"{item}.j2"
                if not jinja.exists():
                    result.findings.append(
                        Finding(
                            check="viola_helm",
                            severity=Severity.ERROR,
                            title=f"템플릿 누락: templates/{item}.j2",
                            location=str(jinja),
                            suggestion="render loop 에 항목을 추가했다면 동명의 .j2 파일도 만들어야 합니다.",
                        )
                    )

        # ----- 4. values_files targets exist in copy loop --------------------
        # The viola_helm tasks reference files like
        # ``{{ kube_config_dir }}/values-istiod.yaml``.
        kube_dir_re = re.compile(r"\{\{\s*kube_config_dir\s*\}\}/([A-Za-z0-9_.\-]+)")
        for chart, values_files in helm_chart_refs:
            for vf in values_files:
                m = kube_dir_re.search(vf)
                if not m:
                    continue
                fname = m.group(1)
                if fname not in all_copy:
                    result.findings.append(
                        Finding(
                            check="viola_helm",
                            severity=Severity.ERROR,
                            title=f"values_files 가 가리키는 파일이 copy 루프에 없음: {fname}",
                            detail=f"chart={chart}, values_files={vf}",
                            location=str(tasks_file),
                            suggestion=(
                                "copy 루프에 항목을 추가하거나, values_files 경로를 올바른 파일로 수정."
                            ),
                        )
                    )

        # ----- 5. chart_ref 'viola-helm/<x>' ↔ helm/<x>/Chart.yaml ----------
        packaging_root_cfg = cfg.get("packaging_root")
        if isinstance(packaging_root_cfg, str) and packaging_root_cfg:
            packaging_root: Path | None = Path(packaging_root_cfg)
            if not packaging_root.is_absolute():
                packaging_root = (tree.root / packaging_root).resolve()
        else:
            packaging_root = _detect_packaging_root(tree.root)

        if packaging_root and (packaging_root / "helm").is_dir():
            helm_dir = packaging_root / "helm"
            available_charts = {
                p.name for p in helm_dir.iterdir() if p.is_dir() and (p / "Chart.yaml").exists()
            }
            result.findings.append(
                Finding(
                    check="viola_helm",
                    severity=Severity.INFO,
                    title=f"packaging helm/ 검사: {len(available_charts)}개 차트 발견",
                    detail=f"root={packaging_root}, charts={sorted(available_charts)}",
                )
            )
            for chart_name in chart_refs_from_text:
                if chart_name not in available_charts:
                    result.findings.append(
                        Finding(
                            check="viola_helm",
                            severity=Severity.ERROR,
                            title=f"chart_ref 'viola-helm/{chart_name}' 에 대응하는 helm/{chart_name}/ 부재",
                            location=str(helm_dir),
                            suggestion=(
                                f"helm/{chart_name}/Chart.yaml 을 추가하거나 chart_ref 이름을 기존 차트로 수정."
                            ),
                        )
                    )
        else:
            result.findings.append(
                Finding(
                    check="viola_helm",
                    severity=Severity.INFO,
                    title="packaging root 자동 감지 실패 → chart_ref 교차 검증 생략",
                    suggestion=(
                        "config 에서 viola_helm.packaging_root 를 지정하거나, "
                        "kubespray tree 가 viola-packaging/kubespray/<ver>/999_kubespray "
                        "구조 안에 있는지 확인하세요."
                    ),
                )
            )

        # ----- 6. Required runtime variables ----------------------------------
        required = cfg.get("required_runtime_vars") or DEFAULT_REQUIRED_RUNTIME_VARS
        runtime_provided: set[str] = set(cfg.get("runtime_provided") or [])
        merged_vars = set(tree.all_vars().keys())
        # Anything mentioned in the role's defaults/main.yml is also "defined".
        defaults_file = role_dir / "defaults" / "main.yml"
        if defaults_file.exists():
            data = yaml.safe_load(defaults_file.read_text(encoding="utf-8")) or {}
            if isinstance(data, dict):
                merged_vars.update(data.keys())

        for var in required:
            if var in merged_vars or var in runtime_provided:
                continue
            result.findings.append(
                Finding(
                    check="viola_helm",
                    severity=Severity.ERROR,
                    title=f"필수 런타임 변수 미정의: {var}",
                    detail=(
                        "viola_helm role 이 사용하는 변수가 group_vars / defaults 어디에도 없습니다."
                    ),
                    suggestion=(
                        "inventory/local/group_vars/all/offline.yml 같은 파일에 정의하거나, "
                        "config 의 viola_helm.runtime_provided 에 추가해 외부 주입을 명시하세요."
                    ),
                )
            )

        # ----- 7. role wired into cluster.yml ---------------------------------
        wired = _scan_cluster_playbooks_for_role(tree.root)
        if not wired:
            result.findings.append(
                Finding(
                    check="viola_helm",
                    severity=Severity.ERROR,
                    title="cluster.yml 에서 viola_helm role 참조를 찾지 못함",
                    suggestion=(
                        "playbooks/cluster.yml 에 "
                        "'- { role: kubernetes-apps/viola_helm, tags: viola_helm }' 같은 항목이 필요합니다."
                    ),
                )
            )
        else:
            result.findings.append(
                Finding(
                    check="viola_helm",
                    severity=Severity.INFO,
                    title=f"cluster.yml 와이어업 확인: {wired}",
                )
            )

    return result
