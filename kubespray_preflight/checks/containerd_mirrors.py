"""containerd registry-mirror coverage.

In an offline / air-gapped setup, kubespray usually patches in
``containerd_registries`` or ``containerd_registries_mirrors`` so that
public registry hostnames (``registry.k8s.io``, ``quay.io``, …) are
transparently rewritten to a private mirror.

This check confirms **every** image host referenced by kubespray defaults
is covered by that mapping. A missing entry means containerd will try
to reach the public registry and fail.

Recognised variable shapes:
* ``containerd_registries: { "registry.k8s.io": "https://mirror/..." }``  (legacy)
* ``containerd_registries_mirrors:
     - prefix: "registry.k8s.io"
       mirrors:
         - host: "https://mirror/..."``  (newer kubespray)
* ``crio_registries`` (CRI-O equivalent)
"""

from __future__ import annotations

from typing import Iterable

from ..kubespray_meta import KubesprayTree, collect_image_refs
from ..models import CheckResult, Finding, Severity
from ._util import timed


def _split_image_host(image: str) -> str:
    if "/" not in image:
        return "docker.io"
    head = image.split("/", 1)[0]
    if "." in head or ":" in head or head == "localhost":
        return head
    return "docker.io"


def _covered_hosts(merged: dict) -> set[str]:
    out: set[str] = set()

    legacy = merged.get("containerd_registries")
    if isinstance(legacy, dict):
        out.update(k for k in legacy if isinstance(k, str))

    mirrors = merged.get("containerd_registries_mirrors")
    if isinstance(mirrors, list):
        for entry in mirrors:
            if isinstance(entry, dict):
                p = entry.get("prefix")
                if isinstance(p, str):
                    out.add(p)

    crio = merged.get("crio_registries")
    if isinstance(crio, list):
        for entry in crio:
            if isinstance(entry, dict):
                p = entry.get("prefix") or entry.get("location")
                if isinstance(p, str):
                    out.add(p)

    nerdctl_hosts = merged.get("nerdctl_extra_flags")
    if isinstance(nerdctl_hosts, str) and "insecure-registry" in nerdctl_hosts:
        # 굳이 파싱 안 하고 단순 표시
        out.add("__nerdctl_insecure_present__")

    return {h.lower() for h in out}


def _is_covered(host: str, covered: Iterable[str]) -> bool:
    """A host is covered if it appears verbatim or any covered entry is a
    suffix of it (kubespray supports ``"*"`` and prefix entries)."""
    h = host.lower()
    for c in covered:
        if c == "*" or c == h:
            return True
        if c.startswith("*.") and h.endswith(c[1:]):
            return True
    return False


def run(ctx: dict) -> CheckResult:
    tree: KubesprayTree = ctx["tree"]
    with timed("containerd_mirrors") as result:
        merged = tree.all_vars()
        cm = str(
            merged.get("container_manager") or merged.get("etcd_deployment_type") or "containerd"
        )

        if cm not in ("containerd", "crio", "cri-o"):
            result.findings.append(
                Finding(
                    check="containerd_mirrors",
                    severity=Severity.INFO,
                    title=f"container_manager={cm} → mirror 매핑 점검 생략",
                )
            )
            return result

        images = collect_image_refs(tree)
        if not images:
            result.findings.append(
                Finding(
                    check="containerd_mirrors",
                    severity=Severity.INFO,
                    title="이미지 참조를 찾지 못해 미러 점검 생략",
                )
            )
            return result

        covered = _covered_hosts(merged)
        if not covered:
            result.findings.append(
                Finding(
                    check="containerd_mirrors",
                    severity=Severity.WARN,
                    title="containerd_registries[_mirrors] 가 비어있음",
                    suggestion=(
                        "오프라인 환경이라면 모든 외부 호스트가 사설 미러로 매핑되도록 "
                        "containerd_registries_mirrors 를 정의하세요."
                    ),
                )
            )

        hosts: dict[str, list[str]] = {}
        for item in images:
            host = _split_image_host(item["image"])
            hosts.setdefault(host, []).append(item["image"])

        result.findings.append(
            Finding(
                check="containerd_mirrors",
                severity=Severity.INFO,
                title=f"참조 이미지 호스트 {len(hosts)}종, 미러 매핑 {len(covered)}건",
                detail="hosts: " + ", ".join(sorted(hosts.keys())),
            )
        )

        for host, refs in sorted(hosts.items()):
            if _is_covered(host, covered):
                continue
            sample = "\n  ".join(refs[:3])
            result.findings.append(
                Finding(
                    check="containerd_mirrors",
                    severity=Severity.ERROR,
                    title=f"미러 매핑에 빠진 호스트: {host}",
                    detail=f"affected images:\n  {sample}",
                    suggestion=(
                        f"containerd_registries_mirrors 에 prefix='{host}' 항목을 추가하거나, "
                        "이미지 변수의 *_image_repo 가 사설 호스트를 가리키도록 group_vars 에 override 하세요."
                    ),
                )
            )
    return result
