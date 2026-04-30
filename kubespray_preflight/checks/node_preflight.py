"""SSH 기반 노드 사전 점검.

kubespray 가 실제로 접속할 모든 노드 (k8s_cluster + haproxy 그룹) 에 SSH 로
연결해서 다음 항목을 확인합니다:

1. SSH 접속 가능 여부
2. OS 버전 (Ubuntu 20.04+)
3. 디스크 여유 공간 (/var/lib, /etc, /tmp 등, 설정 가능)
4. 포트 충돌 (6443, 2379, 2380, 10250 등 — 신규 설치 시 LISTEN 중이면 경고)
5. 커널 모듈 가용성 (br_netfilter, ip_vs, overlay 등)
6. BPF 지원 여부 (kube_network_plugin=cilium 일 때 커널 5.4+, /sys/fs/bpf)
7. Python3 설치 여부 (Ansible 의존)
8. CPU / 메모리 최소 요건 (control-plane 2 core / 2 GB, worker 1 core / 1 GB)
9. NTP 시간 동기화 상태 (etcd 는 노드 간 500ms 이상 차이 시 클러스터 형성 실패)
10. hostname / DNS 해석 (노드들이 서로 이름으로 접근 가능한지)

노드 목록과 SSH 크리덴셜은 inventory 에서 자동 추출합니다.
이 체크는 ``node_preflight`` config 섹션이 없으면 자동으로 skip 됩니다
(실제 노드에 접속하므로 CI 에서는 활성화하지 않는 경우가 많습니다).
"""

from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any

from ..kubespray_meta import KubesprayTree
from ..models import CheckResult, Finding, Severity
from ..ssh import SSHSession
from ._util import skipped, timed

DEFAULT_DISK_MIN_GB: dict[str, int] = {
    "/var/lib": 20,
    "/etc": 1,
    "/tmp": 5,
}
DEFAULT_PORTS_FREE = [6443, 2379, 2380, 10250, 10255, 10257, 10259]
# CPU/메모리 최소 요건 (role 별)
MIN_CPU_CONTROL_PLANE = 2
MIN_MEM_CONTROL_PLANE_MB = 2048
MIN_CPU_WORKER = 1
MIN_MEM_WORKER_MB = 1024
# NTP 허용 오차 (초). 500ms 이상이면 etcd 클러스터 형성 실패 가능
NTP_OFFSET_WARN_SEC = 0.5
NTP_OFFSET_ERROR_SEC = 2.0
DEFAULT_KERNEL_MODULES = [
    "br_netfilter",
    "ip_vs",
    "ip_vs_rr",
    "ip_vs_wrr",
    "ip_vs_sh",
    "overlay",
]
MIN_BPF_KERNEL = (5, 4)


@dataclass
class _NodeTarget:
    name: str
    host: str
    user: str
    key_file: str | None = None
    password: str | None = None
    port: int = 22
    groups: list[str] = field(default_factory=list)


def _collect_targets(tree: KubesprayTree, cfg: dict) -> list[_NodeTarget]:
    all_vars = tree.all_vars()
    global_user: str = cfg.get("ssh_user") or str(all_vars.get("ansible_user", "ubuntu"))
    global_key: str | None = cfg.get("ssh_key") or (
        str(all_vars.get("ansible_ssh_private_key_file", "")) or None
    )
    global_pass: str | None = cfg.get("ssh_password")
    ssh_port = int(cfg.get("ssh_port", 22))

    candidate_groups = [
        "k8s_cluster",
        "kube_control_plane",
        "kube_node",
        "etcd",
        "haproxy",
    ]
    candidate_hosts: set[str] = set()
    for g in candidate_groups:
        candidate_hosts.update(tree.groups.get(g, []))

    targets: list[_NodeTarget] = []
    seen: set[str] = set()
    for hname in candidate_hosts:
        if hname in seen:
            continue
        seen.add(hname)
        h = tree.hosts.get(hname)
        if not h:
            continue
        ip = h.ansible_host or hname
        user = h.ansible_user or global_user
        hv = tree.host_vars.get(hname, {})
        key = hv.get("ansible_ssh_private_key_file") or global_key
        targets.append(
            _NodeTarget(
                name=hname,
                host=ip,
                user=user,
                key_file=str(key) if key else None,
                password=global_pass,
                port=ssh_port,
                groups=h.groups,
            )
        )
    return targets


# ──────────────────────────────────────────────────────────────────────────────
# Per-node checks
# ──────────────────────────────────────────────────────────────────────────────


def _check_os(ssh: SSHSession, name: str, host: str, timeout: int) -> list[Finding]:
    findings: list[Finding] = []
    rc, out, _ = ssh.run("cat /etc/os-release", timeout=timeout)
    if rc != 0:
        findings.append(
            Finding(
                check="node_preflight",
                severity=Severity.WARN,
                title=f"[{name}] OS 정보 읽기 실패",
                location=host,
            )
        )
        return findings

    pretty = re.search(r'PRETTY_NAME="([^"]+)"', out)
    os_label = pretty.group(1) if pretty else out.strip()[:60]
    findings.append(
        Finding(
            check="node_preflight",
            severity=Severity.INFO,
            title=f"[{name}] OS: {os_label}",
            location=host,
        )
    )

    ver_match = re.search(r'VERSION_ID="([^"]+)"', out)
    if ver_match:
        try:
            ver = float(ver_match.group(1))
            if ver < 20.04:
                findings.append(
                    Finding(
                        check="node_preflight",
                        severity=Severity.ERROR,
                        title=f"[{name}] OS 버전 미달: {ver} (최소 Ubuntu 20.04 필요)",
                        location=host,
                        suggestion="Ubuntu 20.04 이상으로 업그레이드하세요.",
                    )
                )
        except ValueError:
            pass
    return findings


def _check_disk(
    ssh: SSHSession, name: str, host: str, disk_min: dict[str, int], timeout: int
) -> list[Finding]:
    findings: list[Finding] = []
    for path, min_gb in disk_min.items():
        rc, out, _ = ssh.run(
            f"df -BG {path} 2>/dev/null | awk 'NR==2{{print $4}}'", timeout=timeout
        )
        if rc != 0 or not out.strip():
            continue
        avail_str = out.strip().rstrip("G")
        try:
            avail_gb = int(avail_str)
        except ValueError:
            continue

        if avail_gb < min_gb:
            findings.append(
                Finding(
                    check="node_preflight",
                    severity=Severity.ERROR,
                    title=f"[{name}] 디스크 부족: {path} ({avail_gb}GB < {min_gb}GB 필요)",
                    location=host,
                    suggestion=f"{path} 파티션에 최소 {min_gb}GB 여유 공간을 확보하세요.",
                )
            )
        else:
            findings.append(
                Finding(
                    check="node_preflight",
                    severity=Severity.INFO,
                    title=f"[{name}] 디스크 OK: {path} ({avail_gb}GB 여유)",
                    location=host,
                )
            )
    return findings


def _check_ports(
    ssh: SSHSession, name: str, host: str, ports: list[int], timeout: int
) -> list[Finding]:
    findings: list[Finding] = []
    rc, out, _ = ssh.run(
        "ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null", timeout=timeout
    )
    if rc != 0 or not out.strip():
        return findings

    for port in ports:
        # ss/netstat 출력에서 :PORT 패턴 탐지
        if re.search(rf":{port}[\s\t]", out) or re.search(rf":{port}$", out, re.MULTILINE):
            findings.append(
                Finding(
                    check="node_preflight",
                    severity=Severity.WARN,
                    title=f"[{name}] 포트 이미 사용 중: {port}",
                    location=host,
                    detail="재설치 시나리오라면 정상입니다. 신규 설치라면 프로세스를 확인하세요.",
                    suggestion="ss -tlnp 로 어떤 프로세스가 사용 중인지 확인하세요.",
                )
            )
    return findings


def _check_kernel_modules(
    ssh: SSHSession, name: str, host: str, modules: list[str], timeout: int
) -> list[Finding]:
    findings: list[Finding] = []
    rc, lsmod_out, _ = ssh.run("lsmod", timeout=timeout)
    loaded: set[str] = set()
    if rc == 0:
        for line in lsmod_out.splitlines()[1:]:
            parts = line.split()
            if parts:
                loaded.add(parts[0])

    for mod in modules:
        if mod in loaded:
            continue
        rc2, _, _ = ssh.run(f"modinfo {mod} 2>/dev/null", timeout=timeout)
        if rc2 == 0:
            findings.append(
                Finding(
                    check="node_preflight",
                    severity=Severity.WARN,
                    title=f"[{name}] 커널 모듈 미로드: {mod}",
                    location=host,
                    detail="Kubespray 가 부트스트랩 단계에서 자동으로 modprobe 합니다.",
                )
            )
        else:
            findings.append(
                Finding(
                    check="node_preflight",
                    severity=Severity.ERROR,
                    title=f"[{name}] 커널 모듈 사용 불가: {mod}",
                    location=host,
                    suggestion=(
                        f"커널에 {mod} 모듈이 포함돼 있는지 확인하세요. "
                        "커널 업그레이드 또는 linux-modules-extra 패키지 설치가 필요할 수 있습니다."
                    ),
                )
            )
    return findings


def _check_bpf(ssh: SSHSession, name: str, host: str, timeout: int) -> list[Finding]:
    findings: list[Finding] = []

    rc, uname_out, _ = ssh.run("uname -r", timeout=timeout)
    if rc == 0:
        kernel_ver = uname_out.strip()
        m = re.match(r"(\d+)\.(\d+)", kernel_ver)
        if m:
            major, minor = int(m.group(1)), int(m.group(2))
            if (major, minor) < MIN_BPF_KERNEL:
                findings.append(
                    Finding(
                        check="node_preflight",
                        severity=Severity.ERROR,
                        title=(
                            f"[{name}] Cilium BPF 요구 커널 미달: {kernel_ver} "
                            f"(최소 {MIN_BPF_KERNEL[0]}.{MIN_BPF_KERNEL[1]} 필요)"
                        ),
                        location=host,
                        suggestion=(
                            f"커널을 {MIN_BPF_KERNEL[0]}.{MIN_BPF_KERNEL[1]} 이상으로 "
                            "업그레이드하세요 (HWE 커널 권장)."
                        ),
                    )
                )
            else:
                findings.append(
                    Finding(
                        check="node_preflight",
                        severity=Severity.INFO,
                        title=f"[{name}] 커널 버전 OK: {kernel_ver}",
                        location=host,
                    )
                )

    # BPF 파일시스템 마운트 확인
    rc2, bpf_out, _ = ssh.run(
        "mountpoint /sys/fs/bpf 2>/dev/null && echo mounted || echo not_mounted",
        timeout=timeout,
    )
    if "not_mounted" in bpf_out or rc2 != 0:
        findings.append(
            Finding(
                check="node_preflight",
                severity=Severity.WARN,
                title=f"[{name}] /sys/fs/bpf 미마운트",
                location=host,
                detail="Cilium 이 시작 시 자동으로 마운트합니다.",
            )
        )

    return findings


def _check_python3(ssh: SSHSession, name: str, host: str, timeout: int) -> list[Finding]:
    findings: list[Finding] = []
    rc, out, _ = ssh.run("python3 --version 2>&1", timeout=timeout)
    if rc == 0:
        findings.append(
            Finding(
                check="node_preflight",
                severity=Severity.INFO,
                title=f"[{name}] Python3 확인: {out.strip()}",
                location=host,
            )
        )
    else:
        findings.append(
            Finding(
                check="node_preflight",
                severity=Severity.ERROR,
                title=f"[{name}] Python3 미설치",
                location=host,
                suggestion=(
                    "sudo apt install -y python3 을 먼저 실행하거나 "
                    "Kubespray raw bootstrap 단계가 설치를 처리하는지 확인하세요."
                ),
            )
        )
    return findings


def _check_resources(
    ssh: SSHSession,
    name: str,
    host: str,
    groups: list[str],
    timeout: int,
) -> list[Finding]:
    """CPU core 수와 메모리 용량이 role 별 최소 요건을 충족하는지 확인."""
    findings: list[Finding] = []
    is_cp = "kube_control_plane" in groups

    min_cpu = MIN_CPU_CONTROL_PLANE if is_cp else MIN_CPU_WORKER
    min_mem = MIN_MEM_CONTROL_PLANE_MB if is_cp else MIN_MEM_WORKER_MB
    role_label = "control-plane" if is_cp else "worker"

    # CPU
    rc, out, _ = ssh.run("nproc", timeout=timeout)
    if rc == 0:
        try:
            cpu_count = int(out.strip())
            if cpu_count < min_cpu:
                findings.append(
                    Finding(
                        check="node_preflight",
                        severity=Severity.ERROR,
                        title=(
                            f"[{name}] CPU 부족: {cpu_count} core "
                            f"(최소 {min_cpu} core 필요 — {role_label})"
                        ),
                        location=host,
                        suggestion=f"{role_label} 노드에는 최소 {min_cpu} vCPU 가 필요합니다.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        check="node_preflight",
                        severity=Severity.INFO,
                        title=f"[{name}] CPU OK: {cpu_count} core",
                        location=host,
                    )
                )
        except ValueError:
            pass

    # 메모리 (MemTotal kB → MB)
    rc, out, _ = ssh.run(
        "grep MemTotal /proc/meminfo | awk '{print $2}'", timeout=timeout
    )
    if rc == 0:
        try:
            mem_kb = int(out.strip())
            mem_mb = mem_kb // 1024
            if mem_mb < min_mem:
                findings.append(
                    Finding(
                        check="node_preflight",
                        severity=Severity.ERROR,
                        title=(
                            f"[{name}] 메모리 부족: {mem_mb}MB "
                            f"(최소 {min_mem}MB 필요 — {role_label})"
                        ),
                        location=host,
                        suggestion=f"{role_label} 노드에는 최소 {min_mem}MB RAM 이 필요합니다.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        check="node_preflight",
                        severity=Severity.INFO,
                        title=f"[{name}] 메모리 OK: {mem_mb}MB",
                        location=host,
                    )
                )
        except ValueError:
            pass

    return findings


def _check_ntp(ssh: SSHSession, name: str, host: str, timeout: int) -> list[Finding]:
    """NTP / chrony 시간 동기화 상태 확인.

    etcd 는 노드 간 시간 차가 500ms 이상이면 클러스터 형성/리더 선출에 실패합니다.
    """
    findings: list[Finding] = []

    # chronyc tracking → 'System time' 또는 'RMS offset' 행 파싱
    rc, out, _ = ssh.run("chronyc tracking 2>/dev/null", timeout=timeout)
    if rc == 0 and out.strip():
        offset_sec: float | None = None
        for line in out.splitlines():
            # "System time     :  0.000012345 seconds fast of NTP time"
            # "RMS offset      :  0.000123456 seconds"
            m = re.search(r":\s+([\d.]+)\s+seconds", line, re.IGNORECASE)
            if m and ("system time" in line.lower() or "rms offset" in line.lower()):
                try:
                    offset_sec = float(m.group(1))
                    break
                except ValueError:
                    pass

        if offset_sec is not None:
            if offset_sec >= NTP_OFFSET_ERROR_SEC:
                findings.append(
                    Finding(
                        check="node_preflight",
                        severity=Severity.ERROR,
                        title=f"[{name}] NTP 시간 오차 심각: {offset_sec:.3f}s",
                        location=host,
                        suggestion=(
                            "chrony/ntpd 서비스를 재시작하고 오차를 500ms 미만으로 줄이세요. "
                            "`sudo chronyc makestep` 으로 강제 동기화 가능합니다."
                        ),
                    )
                )
            elif offset_sec >= NTP_OFFSET_WARN_SEC:
                findings.append(
                    Finding(
                        check="node_preflight",
                        severity=Severity.WARN,
                        title=f"[{name}] NTP 시간 오차 경고: {offset_sec:.3f}s (etcd 한계 500ms)",
                        location=host,
                        suggestion="`sudo chronyc makestep` 으로 강제 동기화하세요.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        check="node_preflight",
                        severity=Severity.INFO,
                        title=f"[{name}] NTP 동기화 OK: 오차 {offset_sec:.3f}s",
                        location=host,
                    )
                )
        else:
            findings.append(
                Finding(
                    check="node_preflight",
                    severity=Severity.INFO,
                    title=f"[{name}] chronyc tracking 파싱 완료 (오차값 추출 불가)",
                    location=host,
                )
            )
        return findings

    # timedatectl 폴백
    rc2, out2, _ = ssh.run("timedatectl show 2>/dev/null || timedatectl 2>/dev/null", timeout=timeout)
    if rc2 == 0 and out2.strip():
        synced = (
            "synchronized=yes" in out2.lower()
            or "ntp synchronized: yes" in out2.lower()
            or "system clock synchronized: yes" in out2.lower()
        )
        if synced:
            findings.append(
                Finding(
                    check="node_preflight",
                    severity=Severity.INFO,
                    title=f"[{name}] NTP 동기화 확인 (timedatectl)",
                    location=host,
                )
            )
        else:
            findings.append(
                Finding(
                    check="node_preflight",
                    severity=Severity.WARN,
                    title=f"[{name}] NTP 미동기화 (timedatectl)",
                    location=host,
                    suggestion=(
                        "chrony 또는 systemd-timesyncd 를 활성화하고 "
                        "NTP 서버에 동기화되어 있는지 확인하세요."
                    ),
                )
            )
        return findings

    findings.append(
        Finding(
            check="node_preflight",
            severity=Severity.WARN,
            title=f"[{name}] NTP 상태 확인 불가 (chronyc / timedatectl 모두 실패)",
            location=host,
            suggestion="chrony 또는 systemd-timesyncd 설치 여부를 확인하세요.",
        )
    )
    return findings


def _check_dns(
    ssh: SSHSession,
    name: str,
    host: str,
    peer_names: list[str],
    peer_hosts: list[str],
    timeout: int,
) -> list[Finding]:
    """노드 hostname 해석 가능 여부 확인.

    각 노드가:
    1. 자신의 hostname 을 해석할 수 있는지 (localhost / /etc/hosts / DNS)
    2. 다른 노드들의 hostname 또는 IP 를 해석할 수 있는지
    """
    findings: list[Finding] = []

    # 자신의 hostname 확인
    rc, hn_out, _ = ssh.run("hostname", timeout=timeout)
    if rc != 0 or not hn_out.strip():
        findings.append(
            Finding(
                check="node_preflight",
                severity=Severity.WARN,
                title=f"[{name}] hostname 명령 실패",
                location=host,
            )
        )
        return findings

    own_hostname = hn_out.strip()

    # hostname → IP 해석 (getent hosts 는 /etc/hosts + DNS 모두 조회)
    rc2, resolve_out, _ = ssh.run(
        f"getent hosts {own_hostname} 2>/dev/null | head -1", timeout=timeout
    )
    if rc2 == 0 and resolve_out.strip():
        findings.append(
            Finding(
                check="node_preflight",
                severity=Severity.INFO,
                title=f"[{name}] 자체 hostname 해석 OK: {own_hostname} → {resolve_out.strip().split()[0]}",
                location=host,
            )
        )
    else:
        findings.append(
            Finding(
                check="node_preflight",
                severity=Severity.ERROR,
                title=f"[{name}] 자체 hostname 해석 실패: {own_hostname}",
                location=host,
                suggestion=(
                    f"/etc/hosts 에 '127.0.0.1 {own_hostname}' 또는 실제 IP 를 추가하거나 "
                    "DNS 서버가 해당 호스트명을 해석할 수 있는지 확인하세요."
                ),
            )
        )

    # 다른 노드 이름/IP 해석 (최대 3개만 샘플링 — 시간 절약)
    for peer_name, peer_ip in zip(peer_names[:3], peer_hosts[:3]):
        if peer_name == name or peer_ip == host:
            continue
        # IP 가 있으면 IP 로 ping, 없으면 이름으로 getent
        target = peer_ip if peer_ip else peer_name
        rc3, out3, _ = ssh.run(
            f"getent hosts {target} 2>/dev/null | head -1", timeout=timeout
        )
        if rc3 == 0 and out3.strip():
            findings.append(
                Finding(
                    check="node_preflight",
                    severity=Severity.INFO,
                    title=f"[{name}] 피어 해석 OK: {peer_name}({target})",
                    location=host,
                )
            )
        else:
            findings.append(
                Finding(
                    check="node_preflight",
                    severity=Severity.WARN,
                    title=f"[{name}] 피어 해석 실패: {peer_name}({target})",
                    location=host,
                    suggestion=(
                        f"/etc/hosts 에 '{target} {peer_name}' 을 추가하거나 "
                        "DNS 서버 설정을 확인하세요."
                    ),
                )
            )

    return findings


def _probe_node(
    target: _NodeTarget,
    cfg: dict,
    bpf_required: bool,
    ssh_timeout: int,
    all_targets: list["_NodeTarget"],
) -> list[Finding]:
    findings: list[Finding] = []
    disk_min: dict[str, int] = cfg.get("disk_min_gb") or DEFAULT_DISK_MIN_GB
    ports: list[int] = cfg.get("required_ports_free") or DEFAULT_PORTS_FREE
    modules: list[str] = cfg.get("required_kernel_modules") or DEFAULT_KERNEL_MODULES
    cmd_timeout = min(ssh_timeout, 30)

    peer_names = [t.name for t in all_targets]
    peer_hosts = [t.host for t in all_targets]

    try:
        with SSHSession(
            host=target.host,
            user=target.user,
            key_filename=target.key_file,
            password=target.password,
            port=target.port,
        ) as ssh:
            findings += _check_os(ssh, target.name, target.host, cmd_timeout)
            findings += _check_resources(ssh, target.name, target.host, target.groups, cmd_timeout)
            findings += _check_ntp(ssh, target.name, target.host, cmd_timeout)
            findings += _check_dns(ssh, target.name, target.host, peer_names, peer_hosts, cmd_timeout)
            findings += _check_disk(ssh, target.name, target.host, disk_min, cmd_timeout)
            findings += _check_ports(ssh, target.name, target.host, ports, cmd_timeout)
            findings += _check_kernel_modules(ssh, target.name, target.host, modules, cmd_timeout)
            if bpf_required:
                findings += _check_bpf(ssh, target.name, target.host, cmd_timeout)
            findings += _check_python3(ssh, target.name, target.host, cmd_timeout)
    except Exception as exc:
        findings.append(
            Finding(
                check="node_preflight",
                severity=Severity.ERROR,
                title=f"[{target.name}] SSH 접속 실패",
                detail=str(exc),
                location=f"{target.user}@{target.host}:{target.port}",
                suggestion=(
                    "SSH 키 파일 경로, 사용자명(ansible_user), 방화벽(포트 22) 을 확인하세요. "
                    "Bastion 호스트가 필요한 경우 ssh_targets 의 bastion 설정을 확인하세요."
                ),
            )
        )
    return findings


# ──────────────────────────────────────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────────────────────────────────────


def run(ctx: dict) -> CheckResult:
    cfg: dict[str, Any] = ctx.get("node_preflight") or {}
    tree: KubesprayTree = ctx["tree"]

    if not cfg:
        return skipped(
            "node_preflight",
            "node_preflight 설정 없음 — SSH 기반 노드 점검 생략 "
            "(CI 환경이나 노드 접근 불가 시 정상)",
        )

    targets = _collect_targets(tree, cfg)
    if not targets:
        return skipped(
            "node_preflight",
            "SSH 점검 대상 노드 없음 (inventory 에 k8s_cluster / haproxy 그룹 없음)",
        )

    concurrency = max(1, min(int(cfg.get("concurrency", 5)), len(targets)))
    budget_seconds = float(cfg.get("budget_seconds", 120))
    ssh_timeout = int(cfg.get("timeout", 15))

    # BPF 체크 여부: Cilium 사용 시만
    all_vars = tree.all_vars()
    bpf_required = (
        bool(cfg.get("bpf_check", True))
        and str(all_vars.get("kube_network_plugin", "")).lower() == "cilium"
    )

    with timed("node_preflight") as result:
        result.findings.append(
            Finding(
                check="node_preflight",
                severity=Severity.INFO,
                title=f"노드 사전 점검 대상: {len(targets)}개",
                detail=", ".join(
                    f"{t.name}({t.host})[{','.join(t.groups)}]" for t in targets
                ),
            )
        )

        deadline = time.monotonic() + budget_seconds
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futures = {
                pool.submit(_probe_node, t, cfg, bpf_required, ssh_timeout, targets): t
                for t in targets
            }
            for fut in as_completed(futures):
                if time.monotonic() > deadline:
                    result.findings.append(
                        Finding(
                            check="node_preflight",
                            severity=Severity.WARN,
                            title=f"전체 시간 예산 {budget_seconds}s 초과 → 남은 노드 점검 중단",
                        )
                    )
                    for f in futures:
                        f.cancel()
                    break
                node_findings = fut.result()
                result.findings.extend(node_findings)

    return result
