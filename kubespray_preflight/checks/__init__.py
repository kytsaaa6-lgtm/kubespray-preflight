"""Preflight check modules."""

from __future__ import annotations

from typing import Callable

from ..models import CheckResult
from . import (
    ansible_static,
    containerd_mirrors,
    custom_diff,
    inventory,
    loadbalancer,
    netplan,
    network_cidr,
    offline_files,
    offline_images,
    proxy,
    runtime,
    target_os,
    variables,
    version_matrix,
    viola_helm,
)

CheckFunc = Callable[[dict], CheckResult]


REGISTRY: dict[str, CheckFunc] = {
    "inventory": inventory.run,
    "ansible_static": ansible_static.run,
    "variables": variables.run,
    "version_matrix": version_matrix.run,
    "runtime": runtime.run,
    "loadbalancer": loadbalancer.run,
    "netplan": netplan.run,
    "network_cidr": network_cidr.run,
    "proxy": proxy.run,
    "containerd_mirrors": containerd_mirrors.run,
    "offline_images": offline_images.run,
    "offline_files": offline_files.run,
    "custom_diff": custom_diff.run,
    "target_os": target_os.run,
    "viola_helm": viola_helm.run,
}


def available_checks() -> list[str]:
    return list(REGISTRY.keys())
