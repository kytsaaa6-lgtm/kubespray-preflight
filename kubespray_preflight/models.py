"""Common data models for preflight findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    OK = "ok"
    INFO = "info"
    WARN = "warn"
    ERROR = "error"
    CRITICAL = "critical"


SEVERITY_ORDER = {
    Severity.OK: 0,
    Severity.INFO: 1,
    Severity.WARN: 2,
    Severity.ERROR: 3,
    Severity.CRITICAL: 4,
}


@dataclass
class Finding:
    check: str
    severity: Severity
    title: str
    detail: str = ""
    location: str | None = None  # file:line, or resource ref
    suggestion: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "severity": self.severity.value,
            "title": self.title,
            "detail": self.detail,
            "location": self.location,
            "suggestion": self.suggestion,
            "evidence": self.evidence,
        }


@dataclass
class CheckResult:
    name: str
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    duration_ms: int = 0
    skipped: bool = False
    skip_reason: str | None = None

    @property
    def worst_severity(self) -> Severity:
        if not self.findings:
            return Severity.OK
        return max(self.findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "worst_severity": self.worst_severity.value,
            "duration_ms": self.duration_ms,
            "error": self.error,
            "skipped": self.skipped,
            "skip_reason": self.skip_reason,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class PreflightReport:
    kubespray_path: str
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime | None = None
    results: list[CheckResult] = field(default_factory=list)
    context: dict[str, Any] = field(default_factory=dict)

    @property
    def worst_severity(self) -> Severity:
        if not self.results:
            return Severity.OK
        return max(
            (r.worst_severity for r in self.results),
            key=lambda s: SEVERITY_ORDER[s],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "kubespray_path": self.kubespray_path,
            "worst_severity": self.worst_severity.value,
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "context": self.context,
            "results": [r.to_dict() for r in self.results],
        }
