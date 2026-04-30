"""Nexus Helm 저장소 접근성 및 차트 존재 확인.

viola_helm role 이 설치하는 모든 Helm 차트 (istio-base, istiod, kiali,
viola-biz-monitoring, fluxcd, velero, vpa 등) 와 Cilium 차트가
구성된 Nexus Helm 저장소에 실제로 존재하는지 검증합니다.

전략:
1. ``<helm_repo_url>/index.yaml`` 을 GET 해서 Helm 표준 저장소 인덱스를 파싱.
2. 필요 차트 이름 목록은 ``roles/kubernetes-apps/viola_helm/tasks/main.yml`` 에서
   ``chart_ref: viola-helm/<name>`` 패턴으로 자동 추출.
   Cilium 은 ``kube_network_plugin == 'cilium'`` 일 때 추가.
3. 각 차트에 대해 index.yaml 의 ``entries`` 에 존재하는지 확인.

Helm 저장소 URL 은 명시 설정이 없으면 group_vars 의 ``helm_repo_url`` 변수에서
자동 추출합니다.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import requests
import yaml

from ..kubespray_meta import KubesprayTree, render_var
from ..models import CheckResult, Finding, Severity
from ._util import skipped, timed

ROLE_REL = Path("roles/kubernetes-apps/viola_helm")
CHART_REF_RE = re.compile(r"chart_ref:\s*['\"]?viola-helm/([A-Za-z0-9_.-]+)['\"]?")
_CRED_RE = re.compile(r"(https?://)([^:@/]+:[^@/]+)@")


def _strip_creds(url: str) -> str:
    return _CRED_RE.sub(r"\1***:***@", url)


def _extract_creds(url: str) -> tuple[str, tuple[str, str] | None]:
    m = _CRED_RE.search(url)
    if m:
        user_pass = m.group(2).split(":", 1)
        return url, (user_pass[0], user_pass[1] if len(user_pass) > 1 else "")
    return url, None


def _auto_detect_charts(tree: KubesprayTree) -> list[str]:
    """viola_helm tasks/main.yml 에서 chart_ref 이름을 자동 추출."""
    tasks_file = tree.root / ROLE_REL / "tasks" / "main.yml"
    if not tasks_file.exists():
        return []
    try:
        text = tasks_file.read_text(encoding="utf-8", errors="replace")
        return list(dict.fromkeys(CHART_REF_RE.findall(text)))
    except Exception:
        return []


def _fetch_index(
    url: str,
    auth: tuple[str, str] | None,
    insecure: bool,
    timeout: int,
) -> tuple[dict | None, str]:
    """index.yaml 를 GET 해서 파싱. (parsed_dict, error_msg) 반환."""
    index_url = url.rstrip("/") + "/index.yaml"
    try:
        resp = requests.get(
            index_url, auth=auth, timeout=timeout, verify=not insecure, allow_redirects=True
        )
        if resp.status_code != 200:
            return None, f"HTTP {resp.status_code} ({index_url})"
        return yaml.safe_load(resp.text) or {}, ""
    except Exception as exc:
        return None, str(exc)


def run(ctx: dict) -> CheckResult:
    cfg: dict[str, Any] = ctx.get("helm_charts") or {}
    tree: KubesprayTree = ctx["tree"]

    # URL 자동 탐지
    url: str | None = cfg.get("url")
    if not url:
        all_vars = tree.all_vars()
        raw = all_vars.get("helm_repo_url")
        if raw:
            url = render_var(str(raw), all_vars)

    if not url:
        return skipped(
            "helm_charts",
            "helm_charts.url 미설정 + group_vars 에서 helm_repo_url 미발견",
        )

    # 크리덴셜
    url, url_creds = _extract_creds(url)
    auth: tuple[str, str] | None = url_creds
    if not auth and cfg.get("username"):
        auth = (cfg["username"], cfg.get("password", ""))

    insecure = bool(cfg.get("insecure", True))
    timeout = int(cfg.get("timeout", 10))
    clean_url = _strip_creds(url)

    # 차트 목록 자동 탐지 또는 config 에서 가져오기
    charts: list[str] = list(cfg.get("charts") or [])
    if not charts:
        charts = _auto_detect_charts(tree)

    # Cilium 차트 추가 (kube_network_plugin == 'cilium' 일 때)
    all_vars = tree.all_vars()
    if str(all_vars.get("kube_network_plugin", "")).lower() == "cilium":
        if "cilium" not in charts:
            charts.append("cilium")

    with timed("helm_charts") as result:
        if not charts:
            result.findings.append(
                Finding(
                    check="helm_charts",
                    severity=Severity.WARN,
                    title="확인할 차트 목록을 탐지하지 못함",
                    detail=(
                        "viola_helm role 이 없거나 tasks/main.yml 에 chart_ref 가 없습니다. "
                        "helm_charts.charts 에 직접 목록을 지정하세요."
                    ),
                )
            )
            return result

        result.findings.append(
            Finding(
                check="helm_charts",
                severity=Severity.INFO,
                title=f"Helm 차트 확인 대상: {len(charts)}개",
                detail=f"repo={clean_url}, charts={charts}",
            )
        )

        # ── index.yaml 취득 ────────────────────────────────────────
        index, err = _fetch_index(url, auth, insecure, timeout)
        if index is None:
            result.findings.append(
                Finding(
                    check="helm_charts",
                    severity=Severity.ERROR,
                    title="Helm 저장소 index.yaml 접근 실패",
                    detail=f"url={clean_url}/index.yaml\n{err}",
                    suggestion=(
                        "Nexus Helm 저장소 URL, 인증(username/password), "
                        "방화벽 / 인터넷 차단 여부를 확인하세요."
                    ),
                )
            )
            return result

        available: set[str] = set(index.get("entries", {}).keys())
        result.findings.append(
            Finding(
                check="helm_charts",
                severity=Severity.INFO,
                title=f"Helm 저장소 차트 목록 취득: {len(available)}개",
                detail=f"available={sorted(available)}",
            )
        )

        # ── 차트별 존재 확인 ──────────────────────────────────────
        for chart in charts:
            if chart in available:
                # 최신 버전 정보도 함께 출력
                versions = [
                    entry.get("version", "?")
                    for entry in (index.get("entries", {}).get(chart) or [])
                ]
                result.findings.append(
                    Finding(
                        check="helm_charts",
                        severity=Severity.INFO,
                        title=f"차트 존재 확인: {chart}",
                        detail=f"available versions={versions[:5]}",
                    )
                )
            else:
                result.findings.append(
                    Finding(
                        check="helm_charts",
                        severity=Severity.ERROR,
                        title=f"Helm 저장소에 차트 없음: {chart}",
                        detail=f"repo={clean_url}",
                        location=str(tree.root / ROLE_REL / "tasks" / "main.yml"),
                        suggestion=(
                            f"Nexus Helm 저장소에 '{chart}' 차트를 업로드하세요. "
                            f"nexus-raw-upload.sh 또는 helm push 를 사용합니다."
                        ),
                    )
                )

    return result
