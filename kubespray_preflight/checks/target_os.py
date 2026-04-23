"""SSH-based OS preconditions on target nodes (optional).

For each host that has SSH credentials, run a small set of strictly
read-only commands and report obvious blockers:

* swap on?                 (kubelet refuses by default)
* SELinux enforcing?       (kubespray expects permissive/disabled unless configured)
* firewalld active?        (often blocks pod-to-pod)
* time / NTP drift
* free disk on / and /var
* kernel modules: br_netfilter, overlay
* sysctl: net.bridge.bridge-nf-call-iptables, net.ipv4.ip_forward
* container runtime presence
"""

from __future__ import annotations

from typing import Any

from ..models import CheckResult, Finding, Severity
from ._util import skipped, timed

CHECK_CMDS = {
    "swap": "swapon --noheadings --raw 2>/dev/null | head -n1",
    "selinux": "command -v getenforce >/dev/null && getenforce || echo NotInstalled",
    "firewalld": "systemctl is-active firewalld 2>/dev/null || echo inactive",
    "ufw": "command -v ufw >/dev/null && ufw status | head -n1 || echo NotInstalled",
    "ntp": "timedatectl 2>/dev/null | grep -E 'synchronized|NTP' | tr -d '\\n'",
    "disk_root": "df -P / | awk 'NR==2 {print $5\" on \"$6}'",
    "disk_var": "df -P /var 2>/dev/null | awk 'NR==2 {print $5\" on \"$6}'",
    "br_netfilter": "lsmod | grep -E '^br_netfilter' || echo NotLoaded",
    "overlay": "lsmod | grep -E '^overlay' || echo NotLoaded",
    "ip_forward": "sysctl -n net.ipv4.ip_forward 2>/dev/null",
    "bridge_nf": "sysctl -n net.bridge.bridge-nf-call-iptables 2>/dev/null",
    "containerd": "systemctl is-active containerd 2>/dev/null || echo inactive",
    "kernel": "uname -r",
}


def _eval(host: str, results: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []

    if results.get("swap", "").strip():
        out.append(
            Finding(
                check="target_os",
                severity=Severity.ERROR,
                title=f"{host}: swap 활성화",
                detail=results["swap"].strip(),
                suggestion="`swapoff -a` 및 /etc/fstab 의 swap 항목 제거.",
            )
        )

    if results.get("selinux", "").strip() == "Enforcing":
        out.append(
            Finding(
                check="target_os",
                severity=Severity.WARN,
                title=f"{host}: SELinux Enforcing",
                suggestion="kubespray 가 별도 설정 없이는 Permissive/Disabled 를 기대합니다.",
            )
        )

    if results.get("firewalld", "").strip() == "active":
        out.append(
            Finding(
                check="target_os",
                severity=Severity.WARN,
                title=f"{host}: firewalld active",
            )
        )

    if results.get("ufw", "").strip().startswith("Status: active"):
        out.append(
            Finding(
                check="target_os",
                severity=Severity.WARN,
                title=f"{host}: ufw active",
            )
        )

    if results.get("ip_forward", "").strip() != "1":
        out.append(
            Finding(
                check="target_os",
                severity=Severity.ERROR,
                title=f"{host}: net.ipv4.ip_forward != 1",
            )
        )

    if results.get("bridge_nf", "").strip() not in ("1", ""):  # blank often means missing module
        out.append(
            Finding(
                check="target_os",
                severity=Severity.WARN,
                title=f"{host}: net.bridge.bridge-nf-call-iptables != 1",
            )
        )

    if "NotLoaded" in results.get("br_netfilter", ""):
        out.append(
            Finding(
                check="target_os",
                severity=Severity.WARN,
                title=f"{host}: br_netfilter 모듈 미로드",
                suggestion="modprobe br_netfilter && /etc/modules-load.d 등록.",
            )
        )

    for k, v in results.items():
        if k.startswith("disk_") and v:
            try:
                pct = int(v.split("%")[0])
                if pct >= 85:
                    out.append(
                        Finding(
                            check="target_os",
                            severity=Severity.WARN if pct < 95 else Severity.ERROR,
                            title=f"{host}: 디스크 사용률 {v}",
                        )
                    )
            except ValueError:
                pass

    out.append(
        Finding(
            check="target_os",
            severity=Severity.INFO,
            title=f"{host}: 정보",
            detail="\n".join(f"{k}: {v.strip()}" for k, v in results.items() if v),
            evidence=results,
        )
    )
    return out


def run(ctx: dict) -> CheckResult:
    targets: list[dict[str, Any]] = ctx.get("ssh_targets") or []
    if not targets:
        return skipped("target_os", "ssh 대상이 비어있음")

    try:
        from ..ssh import SSHSession
    except Exception as exc:
        return skipped("target_os", f"paramiko 로드 실패: {exc}")

    with timed("target_os") as result:
        for target in targets:
            host = target.get("host") or target.get("name", "<unknown>")
            try:
                with SSHSession(
                    host=target["host"],
                    user=target["user"],
                    key_filename=target.get("key"),
                    password=target.get("password"),
                    port=int(target.get("port", 22)),
                    bastion=target.get("bastion"),
                ) as ssh:
                    raw: dict[str, str] = {}
                    for key, cmd in CHECK_CMDS.items():
                        try:
                            rc, out, err = ssh.run(cmd, timeout=15)
                            raw[key] = out.strip() if rc == 0 else (err.strip() or out.strip())
                        except Exception as exc:
                            raw[key] = f"ERR: {exc}"
                    result.findings.extend(_eval(host, raw))
            except Exception as exc:
                result.findings.append(
                    Finding(
                        check="target_os",
                        severity=Severity.ERROR,
                        title=f"{host}: SSH 접속 실패",
                        detail=str(exc),
                    )
                )
    return result
