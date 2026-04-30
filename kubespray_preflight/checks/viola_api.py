"""Viola API 콜백 엔드포인트 헬스 체크.

``finish_provisioning`` role 은 클러스터 프로비저닝 완료 후
``viola_api_service_host`` 로 HTTP 콜백을 보냅니다.

이 체크는 해당 엔드포인트가 접근 가능하고 2xx 를 반환하는지 확인합니다.
신규 설치 전에는 서비스가 아직 없을 수 있으므로 연결 실패는 WARN 으로 처리합니다.
재설치 시나리오에서 서비스가 반드시 올라와 있어야 한다면
``viola_api.strict: true`` 를 설정하면 ERROR 로 올라갑니다.

URL 은 명시 설정이 없으면 group_vars 의 ``viola_api_service_host`` 변수에서
자동 추출합니다.
"""

from __future__ import annotations

import re
from typing import Any

import requests

from ..kubespray_meta import KubesprayTree, render_var
from ..models import CheckResult, Finding, Severity
from ._util import skipped, timed

_CRED_RE = re.compile(r"(https?://)([^:@/]+:[^@/]+)@")


def _strip_creds(url: str) -> str:
    return _CRED_RE.sub(r"\1***:***@", url)


def run(ctx: dict) -> CheckResult:
    cfg: dict[str, Any] = ctx.get("viola_api") or {}
    tree: KubesprayTree = ctx["tree"]
    all_vars = tree.all_vars()

    url: str | None = cfg.get("url")
    if not url:
        raw = all_vars.get("viola_api_service_host")
        if raw:
            rendered = render_var(str(raw), all_vars)
            if rendered and not rendered.startswith("http"):
                rendered = "http://" + rendered
            url = rendered or None

    if not url:
        return skipped(
            "viola_api",
            "viola_api.url 미설정 + group_vars 에서 viola_api_service_host 미발견",
        )

    health_path: str = cfg.get("health_path", "/actuator/health")
    timeout = int(cfg.get("timeout", 10))
    insecure = bool(cfg.get("insecure", False))
    strict = bool(cfg.get("strict", False))
    unreachable_sev = Severity.ERROR if strict else Severity.WARN

    clean_url = _strip_creds(url)
    full_url = url.rstrip("/") + health_path

    with timed("viola_api") as result:
        result.findings.append(
            Finding(
                check="viola_api",
                severity=Severity.INFO,
                title="Viola API 엔드포인트 체크",
                detail=f"url={clean_url}{health_path}",
            )
        )

        try:
            resp = requests.get(
                full_url, timeout=timeout, verify=not insecure, allow_redirects=True
            )

            if 200 <= resp.status_code < 300:
                result.findings.append(
                    Finding(
                        check="viola_api",
                        severity=Severity.INFO,
                        title=f"Viola API 응답 정상 (HTTP {resp.status_code})",
                        detail=f"url={clean_url}{health_path}",
                    )
                )
            elif resp.status_code >= 400:
                result.findings.append(
                    Finding(
                        check="viola_api",
                        severity=Severity.ERROR,
                        title=f"Viola API 오류 응답 (HTTP {resp.status_code})",
                        detail=f"url={clean_url}{health_path}\n{resp.text[:500]}",
                        suggestion=(
                            "Viola API 서비스 로그와 상태를 확인하세요. "
                            "health_path 가 올바른지도 점검하세요."
                        ),
                    )
                )
            else:
                result.findings.append(
                    Finding(
                        check="viola_api",
                        severity=Severity.WARN,
                        title=f"Viola API 예상 외 응답 (HTTP {resp.status_code})",
                        detail=f"url={clean_url}{health_path}",
                    )
                )

        except requests.exceptions.ConnectionError as exc:
            result.findings.append(
                Finding(
                    check="viola_api",
                    severity=unreachable_sev,
                    title="Viola API 도달 불가",
                    detail=str(exc),
                    suggestion=(
                        "신규 설치 전이라면 정상입니다. "
                        "재설치 시나리오라면 viola_api_service_host 설정과 "
                        "서비스 상태를 확인하세요."
                    ),
                )
            )
        except requests.exceptions.Timeout:
            result.findings.append(
                Finding(
                    check="viola_api",
                    severity=unreachable_sev,
                    title=f"Viola API 타임아웃 ({timeout}s)",
                    detail=f"url={clean_url}{health_path}",
                    suggestion="timeout 값을 늘리거나 서비스 응답 속도를 확인하세요.",
                )
            )
        except Exception as exc:
            result.findings.append(
                Finding(
                    check="viola_api",
                    severity=Severity.WARN,
                    title="Viola API 체크 중 예외 발생",
                    detail=str(exc),
                )
            )

    return result
