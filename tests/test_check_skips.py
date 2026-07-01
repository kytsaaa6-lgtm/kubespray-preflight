"""Skip-path coverage for the network / SSH driven checks.

With no offline mirror, MinIO, Helm, apt-mirror, viola-api, netplan template
or node_preflight config present, every one of these checks must degrade
gracefully to a *skip* instead of attempting a connection or crashing.
This is exactly how they behave in an offline CI environment.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from kubespray_preflight import kubespray_meta
from kubespray_preflight.checks import (
    ansible_static,
    apt_mirror,
    helm_charts,
    minio,
    netplan,
    node_preflight,
    offline_files,
    offline_images,
    viola_api,
)


@pytest.fixture()
def ctx(kspray_root: Path) -> dict:
    tree = kubespray_meta.load_tree(kspray_root, Path("inventory/mycluster"))
    return {"tree": tree}


@pytest.mark.parametrize(
    "module",
    [
        offline_images,
        offline_files,
        netplan,
        minio,
        viola_api,
        helm_charts,
        apt_mirror,
        node_preflight,
    ],
    ids=lambda m: m.__name__.rsplit(".", 1)[-1],
)
def test_unconfigured_check_skips(module, ctx: dict) -> None:
    result = module.run(ctx)
    assert result.skipped is True
    assert result.skip_reason


def test_ansible_static_runs_without_linters(ctx: dict) -> None:
    # yamllint / ansible-lint 미설치 환경에서도 예외 없이 결과를 돌려줘야 한다.
    result = ansible_static.run(ctx)
    assert result.name == "ansible_static"
    assert result.error is None
