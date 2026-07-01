"""Netplan template validation.

Many custom kubespray forks add netplan rendering tasks (often for VIPs,
secondary interfaces, bond/VLAN setup) on top of stock kubespray.
This check finds those templates and validates them statically.

What we look for:

* Files matching ``*netplan*`` or ``*.yaml.j2`` under ``templates/network/``
* For each, after Jinja stubbing (just to make YAML parseable):
    - top-level ``network.version`` (must be 2)
    - ``ethernets|bonds|vlans|bridges`` section present
    - ``addresses`` are valid CIDR
    - ``gateway4`` lies in the same subnet as one of the addresses
    - ``mtu`` >= 1280 (IPv6 minimum)
    - addresses do not collide with inventory ``ansible_host`` IPs

Jinja stubbing is intentionally minimal — we only want to confirm the
template *can* produce valid YAML, not assert what it produces with real
vars (that's what dry-run is for).
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

import yaml

from ..kubespray_meta import KubesprayTree
from ..models import CheckResult, Finding, Severity
from ._util import skipped, timed

JINJA_BLOCK = re.compile(r"\{%[^%]*%\}")
JINJA_VAR = re.compile(r"\{\{[^}]*\}\}")


def _stub_jinja(text: str) -> str:
    """Replace all Jinja constructs with placeholders so YAML can parse.

    We do NOT try to render the real values - we just want syntactic YAML.
    The placeholder is a bare alphanumeric token so concatenations like
    ``{{ ansible_host }}/24`` produce a valid YAML scalar (``JINJAVAL/24``)
    instead of a broken quoted string followed by garbage.
    """
    text = JINJA_BLOCK.sub("", text)
    text = JINJA_VAR.sub("JINJAVAL", text)
    return text


def _find_netplan_templates(root: Path) -> list[Path]:
    out: list[Path] = []
    if not root.exists():
        return out
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        name = p.name.lower()
        if "netplan" in name or "01-netcfg" in name:
            out.append(p)
            continue
        if name.endswith((".yaml.j2", ".yml.j2")) and any(
            seg in str(p).lower() for seg in ("/netplan/", "/network/", "/networking/")
        ):
            out.append(p)
    return out


def _walk_addresses(node: Any) -> list[str]:
    """Collect every value under any 'addresses' key in a netplan dict."""
    out: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "addresses" and isinstance(v, list):
                out.extend(str(x) for x in v if isinstance(x, str))
            else:
                out.extend(_walk_addresses(v))
    elif isinstance(node, list):
        for x in node:
            out.extend(_walk_addresses(x))
    return out


def _walk_gateways(node: Any) -> list[str]:
    out: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("gateway4", "gateway6") and isinstance(v, str):
                out.append(v)
            else:
                out.extend(_walk_gateways(v))
    elif isinstance(node, list):
        for x in node:
            out.extend(_walk_gateways(x))
    return out


def _walk_mtus(node: Any) -> list[int]:
    out: list[int] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "mtu" and isinstance(v, (int, str)):
                try:
                    out.append(int(v))
                except (TypeError, ValueError):
                    pass
            else:
                out.extend(_walk_mtus(v))
    elif isinstance(node, list):
        for x in node:
            out.extend(_walk_mtus(x))
    return out


def _validate_doc(path: Path, doc: Any, host_ips: set[str]) -> list[Finding]:
    out: list[Finding] = []
    if not isinstance(doc, dict):
        out.append(
            Finding(
                check="netplan",
                severity=Severity.ERROR,
                title=f"netplan 최상위가 dict 가 아님: {path}",
            )
        )
        return out

    network = doc.get("network")
    if not isinstance(network, dict):
        out.append(
            Finding(
                check="netplan",
                severity=Severity.ERROR,
                title=f"`network:` 섹션 누락: {path}",
                location=str(path),
            )
        )
        return out

    if network.get("version") != 2:
        out.append(
            Finding(
                check="netplan",
                severity=Severity.WARN,
                title=f"network.version != 2: {path}",
                detail=f"value={network.get('version')!r}",
            )
        )

    if not any(k in network for k in ("ethernets", "bonds", "vlans", "bridges", "tunnels")):
        out.append(
            Finding(
                check="netplan",
                severity=Severity.WARN,
                title=f"인터페이스 섹션 없음 (ethernets/bonds/vlans/bridges): {path}",
            )
        )

    addresses = _walk_addresses(network)
    parsed_nets: list[ipaddress._BaseNetwork] = []
    for raw in addresses:
        if "JINJAVAL" in raw:
            continue
        try:
            net = ipaddress.ip_network(raw, strict=False)
            parsed_nets.append(net)
        except ValueError:
            out.append(
                Finding(
                    check="netplan",
                    severity=Severity.ERROR,
                    title=f"주소 파싱 실패: {raw}",
                    location=str(path),
                    suggestion="address 는 CIDR (예: 10.0.0.10/24) 이어야 합니다.",
                )
            )

    for raw in addresses:
        if "JINJAVAL" in raw:
            continue
        try:
            host_only = raw.split("/")[0]
        except Exception:
            continue
        if host_only in host_ips:
            out.append(
                Finding(
                    check="netplan",
                    severity=Severity.ERROR,
                    title=f"netplan 주소 {host_only} 가 inventory 의 ansible_host 와 충돌",
                    location=str(path),
                )
            )

    for gw in _walk_gateways(network):
        if "JINJAVAL" in gw:
            continue
        gw_ip = ipaddress.ip_address(gw) if _is_ip(gw) else None
        if gw_ip is None:
            out.append(
                Finding(
                    check="netplan",
                    severity=Severity.WARN,
                    title=f"gateway 파싱 실패: {gw}",
                    location=str(path),
                )
            )
            continue
        if parsed_nets and not any(gw_ip in n for n in parsed_nets):
            out.append(
                Finding(
                    check="netplan",
                    severity=Severity.ERROR,
                    title=f"gateway {gw} 가 어떤 address 의 서브넷에도 속하지 않음",
                    location=str(path),
                    suggestion="addresses 의 prefix 가 잘못됐거나 gateway 가 잘못된 네트워크에 있습니다.",
                )
            )

    for mtu in _walk_mtus(network):
        if mtu < 1280:
            out.append(
                Finding(
                    check="netplan",
                    severity=Severity.ERROR,
                    title=f"mtu={mtu} 가 IPv6 최소(1280) 미만",
                    location=str(path),
                )
            )
        elif mtu > 9216:
            out.append(
                Finding(
                    check="netplan",
                    severity=Severity.WARN,
                    title=f"mtu={mtu} 가 매우 큼 (jumbo). NIC/스위치 설정과 일치하는지 확인.",
                    location=str(path),
                )
            )

    return out


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def run(ctx: dict) -> CheckResult:
    tree: KubesprayTree = ctx["tree"]
    templates = _find_netplan_templates(tree.root / "roles") + _find_netplan_templates(
        tree.root / "playbooks"
    )

    if not templates:
        return skipped("netplan", "netplan 템플릿이 없는 것으로 보임 (roles/, playbooks/ 스캔)")

    host_ips = {h.ansible_host for h in tree.hosts.values() if h.ansible_host}

    with timed("netplan") as result:
        result.findings.append(
            Finding(
                check="netplan",
                severity=Severity.INFO,
                title=f"netplan 템플릿 {len(templates)}개 발견",
                detail="\n".join(f"- {p.relative_to(tree.root)}" for p in templates),
            )
        )

        for tpl in templates:
            try:
                raw = tpl.read_text(encoding="utf-8", errors="replace")
            except Exception as exc:
                result.findings.append(
                    Finding(
                        check="netplan",
                        severity=Severity.WARN,
                        title=f"읽기 실패: {tpl}",
                        detail=str(exc),
                    )
                )
                continue

            stubbed = _stub_jinja(raw)
            try:
                docs = list(yaml.safe_load_all(stubbed))
            except yaml.YAMLError as exc:
                result.findings.append(
                    Finding(
                        check="netplan",
                        severity=Severity.ERROR,
                        title=f"Jinja 제거 후에도 YAML 파싱 실패: {tpl.relative_to(tree.root)}",
                        detail=str(exc),
                        suggestion="Jinja 블록 외에 들여쓰기 / 따옴표 오류일 가능성이 큽니다.",
                    )
                )
                continue

            for doc in docs:
                if doc is None:
                    continue
                result.findings.extend(_validate_doc(tpl, doc, host_ips))
    return result
