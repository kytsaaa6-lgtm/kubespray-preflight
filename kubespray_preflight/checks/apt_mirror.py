"""APT 미러 접근성 및 패키지 존재 확인.

HAProxy 플레이북이 노드에서 ``apt install haproxy keepalived socat curl`` 을
실행하기 전에, 오프라인 APT 미러가 살아있고 필요 패키지가 실제로 존재하는지
검증합니다.

미러 URL 은 명시 설정이 없으면 group_vars 의 ``ubuntu_repo`` / ``http_server``
변수에서 자동 추출합니다.

구체적으로 확인하는 항목:
1. 미러 기본 URL HTTP 응답 (생존 여부)
2. Ubuntu 릴리스 코드명 자동 탐지 (dists/<codename>/Release HEAD)
3. 지정 패키지가 Packages.gz 에 존재하는지 (grep 방식)
"""

from __future__ import annotations

import gzip
import re
from typing import Any

import requests

from ..kubespray_meta import KubesprayTree, render_var
from ..models import CheckResult, Finding, Severity
from ._util import skipped, timed

DEFAULT_PACKAGES = ["haproxy", "keepalived", "socat", "curl"]
KNOWN_CODENAMES = ["jammy", "focal", "noble", "bionic"]
_CRED_RE = re.compile(r"(https?://)([^:@/]+:[^@/]+)@")


def _strip_creds(url: str) -> str:
    return _CRED_RE.sub(r"\1***:***@", url)


def _extract_creds(url: str) -> tuple[str, tuple[str, str] | None]:
    """URL 에서 http://user:pass@host 형태 크리덴셜 추출. 클린 URL 도 반환."""
    m = _CRED_RE.search(url)
    if m:
        user_pass = m.group(2).split(":", 1)
        return url, (user_pass[0], user_pass[1] if len(user_pass) > 1 else "")
    return url, None


def _detect_codename(
    base_url: str,
    auth: tuple[str, str] | None,
    insecure: bool,
    timeout: int,
) -> str | None:
    for codename in KNOWN_CODENAMES:
        url = f"{base_url.rstrip('/')}/dists/{codename}/Release"
        try:
            resp = requests.head(
                url, auth=auth, timeout=timeout, verify=not insecure, allow_redirects=True
            )
            if resp.status_code == 200:
                return codename
        except Exception:
            pass
    return None


def _check_package_in_mirror(
    base_url: str,
    codename: str,
    package: str,
    auth: tuple[str, str] | None,
    insecure: bool,
    timeout: int,
) -> tuple[bool, str]:
    """Packages.gz (또는 Packages) 에서 패키지 존재 여부 확인."""
    for suffix, compressed in [
        (f"/dists/{codename}/main/binary-amd64/Packages.gz", True),
        (f"/dists/{codename}/main/binary-amd64/Packages", False),
        # flat repo 구조 (dists/ 없이 바로 Packages 가 있는 경우)
        ("/Packages.gz", True),
        ("/Packages", False),
    ]:
        pkg_url = base_url.rstrip("/") + suffix
        try:
            resp = requests.get(
                pkg_url, auth=auth, timeout=timeout, verify=not insecure, allow_redirects=True
            )
            if resp.status_code != 200:
                continue
            if compressed:
                try:
                    content = gzip.decompress(resp.content).decode("utf-8", errors="replace")
                except Exception:
                    content = resp.text
            else:
                content = resp.text

            needle = f"\nPackage: {package}\n"
            if needle in content or content.startswith(f"Package: {package}\n"):
                return True, ""
            return False, ""
        except Exception as exc:
            return False, str(exc)

    return False, "Packages 파일을 찾지 못함 (Packages.gz / Packages 모두 없음)"


def run(ctx: dict) -> CheckResult:
    cfg: dict[str, Any] = ctx.get("apt_mirror") or {}
    tree: KubesprayTree = ctx["tree"]

    # URL 자동 탐지
    url: str | None = cfg.get("url")
    if not url:
        all_vars = tree.all_vars()
        raw = all_vars.get("ubuntu_repo") or all_vars.get("http_server")
        if raw:
            url = render_var(str(raw), all_vars)

    if not url:
        return skipped(
            "apt_mirror",
            "apt_mirror.url 미설정 + group_vars 에서 ubuntu_repo / http_server 미발견",
        )

    # 크리덴셜 처리 (URL 내장 또는 config)
    url, url_creds = _extract_creds(url)
    auth: tuple[str, str] | None = url_creds
    if not auth and cfg.get("username"):
        auth = (cfg["username"], cfg.get("password", ""))

    insecure = bool(cfg.get("insecure", True))
    timeout = int(cfg.get("timeout", 10))
    required_packages: list[str] = list(cfg.get("required_packages") or DEFAULT_PACKAGES)
    clean_url = _strip_creds(url)

    with timed("apt_mirror") as result:
        # ── 1. 기본 접근성 ──────────────────────────────────────
        try:
            resp = requests.get(
                url.rstrip("/") + "/",
                auth=auth,
                timeout=timeout,
                verify=not insecure,
                allow_redirects=True,
            )
            status = resp.status_code
        except Exception as exc:
            result.findings.append(
                Finding(
                    check="apt_mirror",
                    severity=Severity.ERROR,
                    title="APT 미러 도달 불가",
                    detail=str(exc),
                    suggestion=f"url={clean_url} 접근 가능 여부, 방화벽, 네트워크를 확인하세요.",
                )
            )
            return result

        if status in (401, 403):
            result.findings.append(
                Finding(
                    check="apt_mirror",
                    severity=Severity.ERROR,
                    title=f"APT 미러 인증 실패 (HTTP {status})",
                    detail=f"url={clean_url}",
                    suggestion="username / password 를 확인하세요.",
                )
            )
            return result

        result.findings.append(
            Finding(
                check="apt_mirror",
                severity=Severity.INFO,
                title=f"APT 미러 응답 확인 (HTTP {status})",
                detail=f"url={clean_url}",
            )
        )

        # ── 2. 릴리스 코드명 탐지 ────────────────────────────────
        codename = _detect_codename(url, auth, insecure, timeout)
        if not codename:
            result.findings.append(
                Finding(
                    check="apt_mirror",
                    severity=Severity.WARN,
                    title="Ubuntu 릴리스 코드명 자동 탐지 실패",
                    detail=f"확인한 코드명: {KNOWN_CODENAMES}",
                    suggestion=(
                        "미러가 flat repo 구조라면 Packages.gz 위치가 달라 패키지 확인은 생략됩니다. "
                        "dists/<codename>/Release 가 200 을 반환하는지 직접 확인하세요."
                    ),
                )
            )
            return result

        result.findings.append(
            Finding(
                check="apt_mirror",
                severity=Severity.INFO,
                title=f"APT 미러 릴리스 코드명 탐지: {codename}",
            )
        )

        # ── 3. 필요 패키지 존재 확인 ─────────────────────────────
        for pkg in required_packages:
            exists, err = _check_package_in_mirror(url, codename, pkg, auth, insecure, timeout)
            if exists:
                result.findings.append(
                    Finding(
                        check="apt_mirror",
                        severity=Severity.INFO,
                        title=f"패키지 존재 확인: {pkg}",
                    )
                )
            elif err:
                result.findings.append(
                    Finding(
                        check="apt_mirror",
                        severity=Severity.WARN,
                        title=f"패키지 확인 실패 (Packages 파싱 오류): {pkg}",
                        detail=err,
                        suggestion="미러 구조가 표준 Ubuntu APT 레이아웃과 다를 수 있습니다.",
                    )
                )
            else:
                result.findings.append(
                    Finding(
                        check="apt_mirror",
                        severity=Severity.ERROR,
                        title=f"APT 미러에 패키지 없음: {pkg}",
                        detail=f"codename={codename}, mirror={clean_url}",
                        suggestion=(
                            f"오프라인 APT 미러 빌드 시 '{pkg}' 패키지가 포함됐는지 확인하세요. "
                            f"nexus-apt-upload.sh 스크립트를 재실행하거나 패키지를 직접 업로드하세요."
                        ),
                    )
                )

    return result
