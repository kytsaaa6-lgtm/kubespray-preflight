"""Verify every binary URL kubespray will download is reachable in the
offline file mirror.

Each ``*_url``, ``*_chart_url``, ``*_chart_repo`` referenced in kubespray
defaults is rewritten to point at the configured mirror base (when
``rewrite_url_base`` is true) and a ``HEAD`` request is sent. No bytes
are downloaded.

Requests are parallelised with a global time budget so an unresponsive
mirror cannot hang the tool.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from urllib.parse import urlparse

import requests

from ..kubespray_meta import KubesprayTree, collect_download_urls
from ..models import CheckResult, Finding, Severity
from ._util import skipped, timed


def _rewrite(url: str, base: str) -> str:
    p = urlparse(url)
    return base.rstrip("/") + p.path


def _probe(target: str, timeout: int, insecure: bool, auth) -> tuple[int, str]:
    try:
        resp = requests.head(
            target,
            timeout=timeout,
            verify=not insecure,
            auth=auth,
            allow_redirects=True,
        )
        return resp.status_code, ""
    except Exception as exc:
        return 0, str(exc)


def run(ctx: dict) -> CheckResult:
    cfg: dict[str, Any] = ctx.get("offline_files") or {}
    if not cfg or not cfg.get("url"):
        return skipped("offline_files", "offline.files_mirror.url 이 설정되지 않음")

    base = cfg["url"].rstrip("/")
    timeout = int(cfg.get("timeout", 10))
    insecure = bool(cfg.get("insecure", False))
    rewrite = bool(cfg.get("rewrite_url_base", True))
    concurrency = max(1, int(cfg.get("concurrency", 8)))
    budget_seconds = float(cfg.get("budget_seconds", 120))
    auth = None
    if cfg.get("username"):
        auth = (cfg["username"], cfg.get("password", ""))

    tree: KubesprayTree = ctx["tree"]
    urls = collect_download_urls(tree)

    with timed("offline_files") as result:
        if not urls:
            result.findings.append(
                Finding(
                    check="offline_files",
                    severity=Severity.WARN,
                    title="다운로드 URL 을 추출하지 못함",
                )
            )
            return result

        result.findings.append(
            Finding(
                check="offline_files",
                severity=Severity.INFO,
                title=f"확인 대상 URL {len(urls)}개",
                detail=f"mirror={base}, rewrite={rewrite}, concurrency={concurrency}, budget={budget_seconds}s",
            )
        )

        deadline = time.monotonic() + budget_seconds
        completed = 0

        def _do(item: dict[str, str]) -> tuple[dict[str, str], str, int, str]:
            url = item["url"]
            target = _rewrite(url, base) if rewrite else url
            status, err = _probe(target, timeout, insecure, auth)
            return item, target, status, err

        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futures = [pool.submit(_do, it) for it in urls]
            for fut in as_completed(futures):
                if time.monotonic() > deadline:
                    result.findings.append(
                        Finding(
                            check="offline_files",
                            severity=Severity.WARN,
                            title=f"전체 시간 예산 {budget_seconds}s 초과 → 남은 점검 중단",
                            detail=f"completed={completed}/{len(urls)}",
                        )
                    )
                    for f in futures:
                        f.cancel()
                    break
                item, target, status, err = fut.result()
                completed += 1

                if status == 0:
                    result.findings.append(
                        Finding(
                            check="offline_files",
                            severity=Severity.ERROR,
                            title=f"미러 접근 실패: {item['var']}",
                            detail=f"{target}\n{err}",
                        )
                    )
                    continue
                if status == 200:
                    continue
                if status == 404:
                    result.findings.append(
                        Finding(
                            check="offline_files",
                            severity=Severity.ERROR,
                            title=f"미러에 파일 없음: {item['var']}",
                            detail=f"requested: {target}",
                            suggestion="오프라인 빌드 스크립트의 download 단계에 이 URL 이 포함되어 있는지 확인하세요.",
                        )
                    )
                elif status in (401, 403):
                    result.findings.append(
                        Finding(
                            check="offline_files",
                            severity=Severity.WARN,
                            title=f"인증 필요 ({status}): {item['var']}",
                            detail=target,
                        )
                    )
                else:
                    result.findings.append(
                        Finding(
                            check="offline_files",
                            severity=Severity.WARN,
                            title=f"예상 외 status {status}: {item['var']}",
                            detail=target,
                        )
                    )
    return result
