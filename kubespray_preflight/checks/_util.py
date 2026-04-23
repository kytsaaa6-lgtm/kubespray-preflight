"""Shared helpers for check modules."""

from __future__ import annotations

import time
from contextlib import contextmanager
from typing import Iterator

from ..models import CheckResult, Finding, Severity


@contextmanager
def timed(name: str) -> Iterator[CheckResult]:
    result = CheckResult(name=name)
    start = time.perf_counter()
    try:
        yield result
    except Exception as exc:  # noqa: BLE001
        result.error = f"{type(exc).__name__}: {exc}"
        result.findings.append(
            Finding(
                check=name,
                severity=Severity.WARN,
                title=f"{name} 점검 중 예외 발생",
                detail=str(exc),
            )
        )
    finally:
        result.duration_ms = int((time.perf_counter() - start) * 1000)


def skipped(name: str, reason: str) -> CheckResult:
    return CheckResult(
        name=name,
        skipped=True,
        skip_reason=reason,
        findings=[
            Finding(
                check=name,
                severity=Severity.INFO,
                title=f"skip: {reason}",
            )
        ],
    )
