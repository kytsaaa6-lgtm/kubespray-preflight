"""MinIO 연결성, 인증, 버킷 존재 확인.

viola_helm role 은 ``mc alias set`` + ``mc mb`` 로 MinIO 에 버킷을 생성하고,
Velero BackupStorageLocation 을 등록합니다. 이 체크는 배포 전에:

1. MinIO health endpoint (``/minio/health/live``) 가 200 을 반환하는지 확인.
2. AWS SigV4 서명으로 ListBuckets 를 호출해 크리덴셜 유효성 확인.
3. 대상 버킷(``stack_name``) 의 사전 존재 여부 확인 (재설치 시 데이터 충돌 경고).

URL / 크리덴셜은 명시 설정이 없으면 group_vars 의
``minio_url``, ``minio_accessKey``, ``minio_secretKey``, ``stack_name`` 에서
자동 추출합니다. 이 변수들은 runtime-provided 인 경우가 많으므로 없으면 skip 합니다.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import re
from typing import Any
from urllib.parse import urlparse

import requests

from ..kubespray_meta import KubesprayTree, render_var
from ..models import CheckResult, Finding, Severity
from ._util import skipped, timed

_CRED_RE = re.compile(r"(https?://)([^:@/]+:[^@/]+)@")


def _strip_creds(url: str) -> str:
    return _CRED_RE.sub(r"\1***:***@", url)


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _aws_sigv4_headers(
    url: str,
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
) -> dict[str, str]:
    """MinIO S3 호환 API 용 AWS SigV4 Authorization 헤더 생성."""
    now = datetime.datetime.utcnow()
    date_str = now.strftime("%Y%m%d")
    datetime_str = now.strftime("%Y%m%dT%H%M%SZ")

    parsed = urlparse(url)
    host = parsed.netloc
    path = parsed.path or "/"
    query = parsed.query or ""

    canonical_headers = f"host:{host}\nx-amz-date:{datetime_str}\n"
    signed_headers = "host;x-amz-date"
    payload_hash = hashlib.sha256(b"").hexdigest()

    canonical_request = "\n".join(
        ["GET", path, query, canonical_headers, signed_headers, payload_hash]
    )

    credential_scope = f"{date_str}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            datetime_str,
            credential_scope,
            hashlib.sha256(canonical_request.encode()).hexdigest(),
        ]
    )

    signing_key = _sign(
        _sign(
            _sign(
                _sign(f"AWS4{secret_key}".encode("utf-8"), date_str),
                region,
            ),
            "s3",
        ),
        "aws4_request",
    )
    signature = hmac.new(signing_key, string_to_sign.encode(), hashlib.sha256).hexdigest()

    return {
        "x-amz-date": datetime_str,
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        ),
    }


def run(ctx: dict) -> CheckResult:
    cfg: dict[str, Any] = ctx.get("minio") or {}
    tree: KubesprayTree = ctx["tree"]
    all_vars = tree.all_vars()

    def _resolve(var_name: str, cfg_key: str | None = None) -> str | None:
        val = cfg.get(cfg_key or var_name)
        if val:
            return str(val)
        raw = all_vars.get(var_name)
        if raw:
            return render_var(str(raw), all_vars)
        return None

    url = _resolve("minio_url", "url")
    access_key = _resolve("minio_accessKey", "access_key")
    secret_key = _resolve("minio_secretKey", "secret_key")
    stack_name = _resolve("stack_name")

    if not url:
        return skipped(
            "minio",
            "minio.url 미설정 + group_vars 에서 minio_url 미발견 (runtime-provided 변수일 수 있음)",
        )

    insecure = bool(cfg.get("insecure", False))
    timeout = int(cfg.get("timeout", 10))
    clean_url = _strip_creds(url)

    with timed("minio") as result:
        # ── 1. Health endpoint ──────────────────────────────────────
        health_url = url.rstrip("/") + "/minio/health/live"
        try:
            resp = requests.get(
                health_url, timeout=timeout, verify=not insecure, allow_redirects=True
            )
            if resp.status_code == 200:
                result.findings.append(
                    Finding(
                        check="minio",
                        severity=Severity.INFO,
                        title="MinIO health check 성공",
                        detail=f"url={clean_url}/minio/health/live",
                    )
                )
            else:
                result.findings.append(
                    Finding(
                        check="minio",
                        severity=Severity.WARN,
                        title=f"MinIO health check 비정상 응답 (HTTP {resp.status_code})",
                        detail=f"url={clean_url}",
                        suggestion="MinIO 서버가 실행 중인지 확인하세요.",
                    )
                )
        except Exception as exc:
            result.findings.append(
                Finding(
                    check="minio",
                    severity=Severity.ERROR,
                    title="MinIO 도달 불가",
                    detail=f"url={clean_url}\n{exc}",
                    suggestion="MinIO URL, 방화벽, TLS 설정 (insecure 옵션)을 확인하세요.",
                )
            )
            return result

        # ── 2. 인증 확인 (ListBuckets) ─────────────────────────────
        if access_key and secret_key:
            list_url = url.rstrip("/") + "/"
            try:
                headers = _aws_sigv4_headers(list_url, access_key, secret_key)
                resp = requests.get(
                    list_url, headers=headers, timeout=timeout, verify=not insecure
                )
                if resp.status_code == 200:
                    result.findings.append(
                        Finding(
                            check="minio",
                            severity=Severity.INFO,
                            title="MinIO 인증 성공 (ListBuckets)",
                        )
                    )
                elif resp.status_code in (401, 403):
                    result.findings.append(
                        Finding(
                            check="minio",
                            severity=Severity.ERROR,
                            title=f"MinIO 인증 실패 (HTTP {resp.status_code})",
                            detail=f"url={clean_url}",
                            suggestion=(
                                "minio_accessKey / minio_secretKey 가 올바른지 확인하세요. "
                                "Velero 및 mc 명령도 동일 크리덴셜을 사용합니다."
                            ),
                        )
                    )
                else:
                    result.findings.append(
                        Finding(
                            check="minio",
                            severity=Severity.WARN,
                            title=f"MinIO ListBuckets 예상 외 응답 (HTTP {resp.status_code})",
                            detail=resp.text[:500],
                        )
                    )
            except Exception as exc:
                result.findings.append(
                    Finding(
                        check="minio",
                        severity=Severity.WARN,
                        title="MinIO 인증 체크 중 오류",
                        detail=str(exc),
                    )
                )
        else:
            result.findings.append(
                Finding(
                    check="minio",
                    severity=Severity.WARN,
                    title="MinIO 크리덴셜 미설정 — 인증 체크 생략",
                    suggestion=(
                        "minio_accessKey / minio_secretKey 를 "
                        "group_vars 또는 minio.access_key / minio.secret_key 에 지정하세요."
                    ),
                )
            )

        # ── 3. 버킷 존재 여부 ──────────────────────────────────────
        if not stack_name:
            result.findings.append(
                Finding(
                    check="minio",
                    severity=Severity.WARN,
                    title="stack_name 변수 미정의 — 버킷 체크 생략",
                    suggestion=(
                        "stack_name 을 group_vars 에 정의하거나 "
                        "runtime-provided 변수로 파이프라인에서 주입하세요."
                    ),
                )
            )
            return result

        if access_key and secret_key:
            bucket_url = url.rstrip("/") + f"/{stack_name}"
            try:
                headers = _aws_sigv4_headers(bucket_url, access_key, secret_key)
                resp = requests.head(
                    bucket_url, headers=headers, timeout=timeout, verify=not insecure
                )
                if resp.status_code == 200:
                    result.findings.append(
                        Finding(
                            check="minio",
                            severity=Severity.INFO,
                            title=f"MinIO 버킷 이미 존재: {stack_name}",
                            detail=(
                                "재설치 시나리오라면 기존 Velero 백업 데이터가 남아있을 수 있습니다. "
                                "필요 시 버킷 내용을 확인하세요."
                            ),
                        )
                    )
                elif resp.status_code == 404:
                    result.findings.append(
                        Finding(
                            check="minio",
                            severity=Severity.INFO,
                            title=f"MinIO 버킷 없음 — 설치 중 자동 생성됩니다: {stack_name}",
                        )
                    )
                else:
                    result.findings.append(
                        Finding(
                            check="minio",
                            severity=Severity.WARN,
                            title=f"MinIO 버킷 체크 응답 이상 (HTTP {resp.status_code}): {stack_name}",
                        )
                    )
            except Exception as exc:
                result.findings.append(
                    Finding(
                        check="minio",
                        severity=Severity.WARN,
                        title=f"MinIO 버킷 체크 중 오류: {stack_name}",
                        detail=str(exc),
                    )
                )

    return result
