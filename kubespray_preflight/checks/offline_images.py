"""Verify every container image kubespray will pull is present in the
offline private registry.

Strategy: parse the image references out of kubespray defaults
(``*_image_repo`` + ``*_image_tag``), then issue an OCI-spec
``HEAD /v2/<repo>/manifests/<tag>`` against the configured registry.

Requests are sent in parallel (``concurrency``) and the whole check
respects a global ``budget_seconds`` so an unresponsive registry never
hangs the tool.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from urllib.parse import quote

import requests

from ..kubespray_meta import KubesprayTree, collect_image_refs
from ..models import CheckResult, Finding, Severity
from ._util import skipped, timed


def _split_image(image: str) -> tuple[str, str, str]:
    """Return (registry, repository, tag)."""
    tag = "latest"
    repo = image
    if "@sha256:" in repo:
        repo, tag = repo.split("@", 1)
    elif ":" in repo and repo.rsplit(":", 1)[-1].count("/") == 0:
        repo, tag = repo.rsplit(":", 1)
    if "/" in repo:
        first, _, rest = repo.partition("/")
        if "." in first or ":" in first or first == "localhost":
            return first, rest, tag
    return "docker.io", f"library/{repo}" if "/" not in repo else repo, tag


def _head_manifest(
    registry_base: str,
    repository: str,
    tag: str,
    auth: tuple[str, str] | None,
    insecure: bool,
    timeout: int,
) -> tuple[int, str]:
    url = f"{registry_base.rstrip('/')}/v2/{quote(repository, safe='/')}/manifests/{quote(tag, safe='')}"
    headers = {
        "Accept": ", ".join(
            [
                "application/vnd.docker.distribution.manifest.v2+json",
                "application/vnd.docker.distribution.manifest.list.v2+json",
                "application/vnd.oci.image.manifest.v1+json",
                "application/vnd.oci.image.index.v1+json",
            ]
        )
    }
    try:
        resp = requests.head(
            url,
            headers=headers,
            auth=auth,
            timeout=timeout,
            verify=not insecure,
            allow_redirects=True,
        )
        if resp.status_code == 401:
            try:
                resp2 = requests.get(
                    url,
                    headers=headers,
                    auth=auth,
                    timeout=timeout,
                    verify=not insecure,
                )
                return resp2.status_code, url
            except Exception:
                return resp.status_code, url
        return resp.status_code, url
    except Exception as exc:
        return 0, f"{url}  (error: {exc})"


def run(ctx: dict) -> CheckResult:
    cfg: dict[str, Any] = ctx.get("offline_registry") or {}
    if not cfg or not cfg.get("url"):
        return skipped("offline_images", "offline.registry.url 이 설정되지 않음")

    base = cfg["url"].rstrip("/")
    if not base.startswith("http"):
        base = ("http://" if cfg.get("insecure") else "https://") + base
    auth = None
    if cfg.get("username"):
        auth = (cfg["username"], cfg.get("password", ""))
    insecure = bool(cfg.get("insecure", False))
    timeout = int(cfg.get("timeout", 10))
    rewrite = bool(cfg.get("rewrite_registry_host", True))
    concurrency = max(1, int(cfg.get("concurrency", 8)))
    budget_seconds = float(cfg.get("budget_seconds", 120))

    tree: KubesprayTree = ctx["tree"]
    images = collect_image_refs(tree)

    with timed("offline_images") as result:
        if not images:
            result.findings.append(
                Finding(
                    check="offline_images",
                    severity=Severity.WARN,
                    title="이미지 참조를 추출하지 못함",
                    detail="kubespray defaults 폴더 위치가 다른 경우일 수 있습니다.",
                )
            )
            return result

        result.findings.append(
            Finding(
                check="offline_images",
                severity=Severity.INFO,
                title=f"확인 대상 이미지 {len(images)}개",
                detail=(
                    f"registry={base}, rewrite_host={rewrite}, insecure={insecure}, "
                    f"concurrency={concurrency}, budget={budget_seconds}s"
                ),
            )
        )

        deadline = time.monotonic() + budget_seconds
        completed = 0

        def _probe(item: dict[str, str]) -> tuple[dict[str, str], int, str]:
            image = item["image"]
            host, repo, tag = _split_image(image)
            target_repo = repo if rewrite else (f"{host}/{repo}" if host else repo)
            status, url = _head_manifest(base, target_repo, tag, auth, insecure, timeout)
            return item, status, url

        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futures = [pool.submit(_probe, it) for it in images]
            for fut in as_completed(futures):
                if time.monotonic() > deadline:
                    result.findings.append(
                        Finding(
                            check="offline_images",
                            severity=Severity.WARN,
                            title=f"전체 시간 예산 {budget_seconds}s 초과 → 남은 점검 중단",
                            detail=f"completed={completed}/{len(images)}",
                        )
                    )
                    for f in futures:
                        f.cancel()
                    break
                item, status, url = fut.result()
                completed += 1
                image = item["image"]
                _host, repo, tag = _split_image(image)

                if status in (200, 202):
                    continue
                if status == 404:
                    result.findings.append(
                        Finding(
                            check="offline_images",
                            severity=Severity.ERROR,
                            title=f"미러에 이미지 없음: {repo}:{tag}",
                            detail=f"requested: {url}",
                            location=item.get("var"),
                            suggestion="오프라인 미러 빌드 스크립트에 이 이미지가 포함되어 있는지 확인하세요.",
                        )
                    )
                elif status in (401, 403):
                    result.findings.append(
                        Finding(
                            check="offline_images",
                            severity=Severity.WARN,
                            title=f"인증 실패 ({status}): {repo}:{tag}",
                            detail=f"url: {url}",
                            suggestion="username/password 또는 익명 pull 허용 여부를 확인하세요.",
                        )
                    )
                elif status == 0:
                    result.findings.append(
                        Finding(
                            check="offline_images",
                            severity=Severity.ERROR,
                            title=f"레지스트리 도달 불가: {repo}:{tag}",
                            detail=url,
                            suggestion="레지스트리 호스트명 / TLS / 방화벽을 확인하세요.",
                        )
                    )
                else:
                    result.findings.append(
                        Finding(
                            check="offline_images",
                            severity=Severity.WARN,
                            title=f"예상 외 status {status}: {repo}:{tag}",
                            detail=url,
                        )
                    )
    return result
