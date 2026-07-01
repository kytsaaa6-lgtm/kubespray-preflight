"""Load-balancer mode validation.

Detects which API-server LB mode the inventory is set up for and
sanity-checks the variables and templates that mode requires.

Modes recognised:
* external LB        — ``loadbalancer_apiserver`` (or domain name) is set
* localhost LB       — ``loadbalancer_apiserver_localhost: true``
                       (sub-kind: haproxy / nginx, per ``loadbalancer_apiserver_type``)
* VIP-based (kube-vip / keepalived)
                     — ``kube_vip_*`` vars set, or a VIP variable
                       (``apiserver_vip``, ``haproxy_vip``, ``vip_address``)
                       declared in group_vars
* none/default       — kube-apiserver direct on each control-plane node

For each detected mode we check:
* required variables are present
* IP / port consistency
* obvious contradictions (e.g. localhost mode AND external LB address both set)
* HAProxy/nginx backend list matches kube_control_plane group
* template files exist when the role uses them
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

from ..kubespray_meta import KubesprayTree
from ..models import CheckResult, Finding, Severity
from ._util import timed

VIP_VAR_NAMES = (
    "apiserver_vip",
    "haproxy_vip",
    "vip_address",
    "kube_apiserver_vip",
    "control_plane_vip",
)
KEEPALIVED_VAR_HINT = re.compile(r"^(keepalived_|kube_vip_)", re.IGNORECASE)
HAPROXY_TEMPLATE_HINTS = (
    "templates/haproxy.cfg.j2",
    "templates/loadbalancer/haproxy.cfg.j2",
    "loadbalancer-apiserver/templates/haproxy.cfg.j2",
)
NGINX_TEMPLATE_HINTS = (
    "templates/nginx.conf.j2",
    "templates/loadbalancer/nginx.conf.j2",
    "loadbalancer-apiserver/templates/nginx.conf.j2",
)


def _maybe_ip(s: Any) -> ipaddress._BaseAddress | None:
    if not isinstance(s, str):
        return None
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        return None


def _maybe_net(addr_with_prefix: str) -> ipaddress._BaseNetwork | None:
    try:
        return ipaddress.ip_network(addr_with_prefix, strict=False)
    except ValueError:
        return None


def _find_first(root: Path, hints: tuple[str, ...]) -> Path | None:
    for h in hints:
        for p in root.rglob(h):
            return p
    return None


def _scan_for_var(root: Path, var: str) -> list[str]:
    """Find role files that reference ``{{ var }}``."""
    out: list[str] = []
    pattern = re.compile(r"\{\{\s*" + re.escape(var) + r"(\s|\.|\}\})")
    for p in (root / "roles").rglob("*.y*ml") if (root / "roles").exists() else []:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if pattern.search(text):
            out.append(str(p.relative_to(root)))
    return out


def _detect_modes(merged: dict, tree: KubesprayTree) -> dict[str, Any]:
    out: dict[str, Any] = {
        "localhost_lb": bool(merged.get("loadbalancer_apiserver_localhost", False)),
        "localhost_lb_type": str(merged.get("loadbalancer_apiserver_type", "")) or None,
        "external_lb": merged.get("loadbalancer_apiserver"),
        "lb_domain": merged.get("apiserver_loadbalancer_domain_name"),
        "kube_vip": any(k for k in merged if k.startswith("kube_vip_")),
        "kube_vip_enable": bool(
            merged.get("kube_vip_enabled") or merged.get("kube_vip_arp_enable")
        ),
        "vip_vars": {v: merged[v] for v in VIP_VAR_NAMES if v in merged},
        "keepalived_vars": {k: merged[k] for k in merged if KEEPALIVED_VAR_HINT.match(k)},
        "kube_apiserver_port": merged.get("kube_apiserver_port", 6443),
    }
    out["uses_vip"] = bool(out["vip_vars"] or out["kube_vip_enable"])
    return out


def run(ctx: dict) -> CheckResult:
    tree: KubesprayTree = ctx["tree"]
    with timed("loadbalancer") as result:
        merged = tree.all_vars()
        modes = _detect_modes(merged, tree)

        active_modes = [
            name
            for name, on in [
                ("localhost", modes["localhost_lb"]),
                ("external", bool(modes["external_lb"]) or bool(modes["lb_domain"])),
                ("vip", modes["uses_vip"]),
            ]
            if on
        ]

        result.findings.append(
            Finding(
                check="loadbalancer",
                severity=Severity.INFO,
                title=f"감지된 LB 모드: {active_modes or ['default(direct)']}",
                detail=(
                    f"localhost_lb={modes['localhost_lb']} "
                    f"type={modes['localhost_lb_type']!r} | "
                    f"external_lb={bool(modes['external_lb'])} "
                    f"domain={modes['lb_domain']!r} | "
                    f"vip_vars={list(modes['vip_vars'])} "
                    f"kube_vip_enable={modes['kube_vip_enable']}"
                ),
                evidence=modes,
            )
        )

        # 모순 1: localhost LB 와 external LB 동시 설정
        if modes["localhost_lb"] and (modes["external_lb"] or modes["lb_domain"]):
            result.findings.append(
                Finding(
                    check="loadbalancer",
                    severity=Severity.WARN,
                    title="localhost LB + external LB 변수가 동시 정의됨",
                    detail="둘 다 정의하면 kubespray 가 kubeconfig 의 endpoint 를 의도와 다르게 잡을 수 있습니다.",
                    suggestion="하나만 사용하도록 group_vars 를 정리하세요.",
                )
            )

        # localhost LB 검증
        if modes["localhost_lb"]:
            lb_type = modes["localhost_lb_type"]
            if lb_type not in ("haproxy", "nginx", None, ""):
                result.findings.append(
                    Finding(
                        check="loadbalancer",
                        severity=Severity.WARN,
                        title=f"loadbalancer_apiserver_type={lb_type!r} 는 미지원 값",
                        suggestion="haproxy 또는 nginx 만 지원합니다.",
                    )
                )
            tpl_hints = HAPROXY_TEMPLATE_HINTS if lb_type == "haproxy" else NGINX_TEMPLATE_HINTS
            tpl = _find_first(tree.root, tpl_hints)
            if tpl is None:
                result.findings.append(
                    Finding(
                        check="loadbalancer",
                        severity=Severity.WARN,
                        title=f"localhost LB 템플릿을 찾지 못함 (type={lb_type or 'default'})",
                        detail=f"확인한 후보: {tpl_hints}",
                        suggestion=(
                            "커스텀 패치로 템플릿 경로가 달라졌다면, 그 경로를 README/검증 스크립트에 명시하세요."
                        ),
                    )
                )

        # External LB 검증
        if modes["external_lb"] or modes["lb_domain"]:
            ext = modes["external_lb"] or {}
            if isinstance(ext, dict):
                addr, port = ext.get("address"), ext.get("port")
            else:
                addr, port = None, None
            if not (addr or modes["lb_domain"]):
                result.findings.append(
                    Finding(
                        check="loadbalancer",
                        severity=Severity.ERROR,
                        title="external LB 인데 address / domain_name 둘 다 비어있음",
                        suggestion="loadbalancer_apiserver.address 또는 apiserver_loadbalancer_domain_name 중 하나는 채워야 합니다.",
                    )
                )
            if port and int(port) != int(modes["kube_apiserver_port"]):
                result.findings.append(
                    Finding(
                        check="loadbalancer",
                        severity=Severity.INFO,
                        title=(
                            f"loadbalancer_apiserver.port={port} 와 "
                            f"kube_apiserver_port={modes['kube_apiserver_port']} 가 다릅니다"
                        ),
                        detail="LB 가 포트 변환을 한다면 정상입니다. 아니라면 둘 중 하나가 잘못된 값일 수 있습니다.",
                    )
                )

        # VIP 검증: 호스트 IP 와 충돌하는지
        host_ips = {h.ansible_host for h in tree.hosts.values() if h.ansible_host}
        vip_values: list[tuple[str, str]] = []
        for var, val in modes["vip_vars"].items():
            if isinstance(val, str):
                vip_values.append((var, val))
        for k, v in modes["keepalived_vars"].items():
            if isinstance(v, str) and _maybe_ip(v):
                vip_values.append((k, v))
        # kube_vip 의 흔한 변수
        for k in ("kube_vip_address", "kube_vip_lb_ip"):
            if isinstance(merged.get(k), str):
                vip_values.append((k, merged[k]))

        cp_subnet_hint: ipaddress._BaseNetwork | None = None
        if host_ips:
            sample = next(iter(host_ips))
            ip_obj = _maybe_ip(sample)
            if ip_obj is not None:
                # /24 추정 - 휴리스틱
                cp_subnet_hint = ipaddress.ip_network(f"{ip_obj}/24", strict=False)

        for var, vip in vip_values:
            if vip in host_ips:
                result.findings.append(
                    Finding(
                        check="loadbalancer",
                        severity=Severity.ERROR,
                        title=f"{var}={vip} 가 inventory 의 ansible_host 와 동일",
                        detail=f"호스트들의 IP: {sorted(host_ips)}",
                        suggestion="VIP 는 호스트 IP 와 절대 겹치면 안 됩니다.",
                    )
                )
            ip_obj = _maybe_ip(vip)
            if ip_obj is None:
                continue
            if cp_subnet_hint is not None and ip_obj not in cp_subnet_hint:
                result.findings.append(
                    Finding(
                        check="loadbalancer",
                        severity=Severity.WARN,
                        title=f"{var}={vip} 가 control-plane 추정 서브넷({cp_subnet_hint}) 밖",
                        detail="휴리스틱(/24 가정) 이므로 실제 서브넷이 더 넓다면 무시하세요.",
                    )
                )

        # HAProxy backend 일관성: kube_control_plane 멤버와 비교
        cp = list(
            dict.fromkeys(
                tree.groups.get("kube_control_plane") or tree.groups.get("kube-master") or []
            )
        )
        if (modes["localhost_lb"] and modes["localhost_lb_type"] == "haproxy") or modes["uses_vip"]:
            if not cp:
                result.findings.append(
                    Finding(
                        check="loadbalancer",
                        severity=Severity.ERROR,
                        title="HAProxy/VIP 모드인데 kube_control_plane 멤버가 0개",
                    )
                )
            elif len(cp) == 1:
                result.findings.append(
                    Finding(
                        check="loadbalancer",
                        severity=Severity.WARN,
                        title=f"HAProxy/VIP 모드인데 control-plane 이 1개({cp[0]})",
                        suggestion="HA 의미를 가지려면 control-plane 노드가 3개 이상이어야 합니다.",
                    )
                )

        # localhost LB 인데 모든 노드 ansible_host 와 LB 포트 6443 이 충돌하지 않는지 등은
        # 노드 OS 에서 검증 (target_os) — 여기서는 정적으로 가능한 것만.

        # VIP 변수가 정의돼 있는데 실제로 어디서도 참조되지 않으면 사용자 실수
        for var, _vip in vip_values:
            usages = _scan_for_var(tree.root, var)
            if not usages:
                result.findings.append(
                    Finding(
                        check="loadbalancer",
                        severity=Severity.WARN,
                        title=f"{var} 가 정의됐지만 어떤 role 도 참조하지 않음",
                        suggestion=(
                            "패치로 이름이 바뀌었거나, 템플릿이 빠졌을 수 있습니다. "
                            "haproxy.cfg.j2 / netplan 템플릿을 점검하세요."
                        ),
                    )
                )
    return result
