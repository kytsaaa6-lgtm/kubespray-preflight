"""kubespray-preflight CLI."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import typer
import yaml
from rich.console import Console
from typing_extensions import Annotated

from . import __version__, checks, kubespray_meta
from .dryrun import run_check_mode
from .models import PreflightReport, Severity
from .report import render_console, write_json, write_markdown

app = typer.Typer(
    add_completion=False,
    help=(
        "Static + dry-run preflight for customised offline kubespray.\n"
        "실제 설치 없이 인벤토리/변수/오프라인 미러/버전 호환성을 검증합니다."
    ),
)

console = Console()

SEVERITY_LEVELS = {s.value: s for s in Severity}

CONFIG_TOP_KEYS = {
    "kubespray",
    "offline",
    "upstream",
    "ssh_targets",
    "viola_helm",
    # 런타임 인프라 체크 섹션
    "apt_mirror",
    "helm_charts",
    "minio",
    "viola_api",
    "haproxy_network",
    "node_preflight",
}
KUBESPRAY_KEYS = {"inventory"}
OFFLINE_KEYS = {"registry", "files_mirror"}
REGISTRY_KEYS = {
    "url",
    "rewrite_registry_host",
    "insecure",
    "timeout",
    "username",
    "password",
    "concurrency",
    "budget_seconds",
}
FILES_KEYS = {
    "url",
    "rewrite_url_base",
    "insecure",
    "timeout",
    "username",
    "password",
    "concurrency",
    "budget_seconds",
}
UPSTREAM_KEYS = {"ref", "remote"}
VIOLA_HELM_KEYS = {"packaging_root", "required_runtime_vars", "runtime_provided"}
APT_MIRROR_KEYS = {"url", "username", "password", "insecure", "timeout", "required_packages"}
HELM_CHARTS_KEYS = {
    "url",
    "username",
    "password",
    "insecure",
    "timeout",
    "budget_seconds",
    "charts",
}
MINIO_KEYS = {"url", "access_key", "secret_key", "insecure", "timeout"}
VIOLA_API_KEYS = {"url", "health_path", "timeout", "insecure", "strict"}
HAPROXY_NETWORK_KEYS = {"vip", "api_port", "health_port", "timeout", "backends", "strict"}
NODE_PREFLIGHT_KEYS = {
    "ssh_user",
    "ssh_key",
    "ssh_password",
    "ssh_port",
    "timeout",
    "concurrency",
    "budget_seconds",
    "disk_min_gb",
    "required_ports_free",
    "required_kernel_modules",
    "bpf_check",
    "python3_check",
}


def _load_yaml(path: Path) -> dict:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _check_config_typos(cfg: dict) -> list[str]:
    issues: list[str] = []

    def check(section: str, allowed: set[str], data: dict) -> None:
        if not isinstance(data, dict):
            return
        for k in data:
            if k not in allowed:
                issues.append(f"unknown key under {section}: {k!r} (allowed: {sorted(allowed)})")

    for top in cfg:
        if top not in CONFIG_TOP_KEYS:
            issues.append(
                f"unknown top-level config key: {top!r} (allowed: {sorted(CONFIG_TOP_KEYS)})"
            )

    check("kubespray", KUBESPRAY_KEYS, cfg.get("kubespray") or {})
    off = cfg.get("offline") or {}
    check("offline", OFFLINE_KEYS, off)
    check("offline.registry", REGISTRY_KEYS, off.get("registry") or {})
    check("offline.files_mirror", FILES_KEYS, off.get("files_mirror") or {})
    check("upstream", UPSTREAM_KEYS, cfg.get("upstream") or {})
    check("viola_helm", VIOLA_HELM_KEYS, cfg.get("viola_helm") or {})
    check("apt_mirror", APT_MIRROR_KEYS, cfg.get("apt_mirror") or {})
    check("helm_charts", HELM_CHARTS_KEYS, cfg.get("helm_charts") or {})
    check("minio", MINIO_KEYS, cfg.get("minio") or {})
    check("viola_api", VIOLA_API_KEYS, cfg.get("viola_api") or {})
    check("haproxy_network", HAPROXY_NETWORK_KEYS, cfg.get("haproxy_network") or {})
    check("node_preflight", NODE_PREFLIGHT_KEYS, cfg.get("node_preflight") or {})

    return issues


@app.callback(invoke_without_command=True)
def _main(
    ctx: typer.Context,
    version: Annotated[bool, typer.Option("--version", help="버전 출력")] = False,
) -> None:
    if version:
        console.print(f"kubespray-preflight {__version__}")
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        console.print(ctx.get_help())
        raise typer.Exit()


@app.command("list-checks")
def list_checks() -> None:
    """등록된 체크 목록 출력."""
    for name in checks.available_checks():
        console.print(f"- {name}")


@app.command("list-images")
def list_images_cmd(
    kubespray_path: Path = typer.Argument(..., help="kubespray 저장소 루트"),
    inventory: Optional[Path] = typer.Option(None, help="inventory 경로"),
    as_json: bool = typer.Option(
        False, "--json", help="JSON 으로 출력 (mirror sync 스크립트 연동용)"
    ),
) -> None:
    """kubespray 가 pull 할 모든 이미지를 출력. 미러 동기화 스크립트와 연동하기 좋습니다."""
    tree = kubespray_meta.load_tree(kubespray_path.resolve(), inventory)
    images = kubespray_meta.collect_image_refs(tree)
    if as_json:
        print(json.dumps([{"var": i["var"], "image": i["image"]} for i in images], indent=2))
        return
    for it in images:
        print(it["image"])


@app.command("list-urls")
def list_urls_cmd(
    kubespray_path: Path = typer.Argument(..., help="kubespray 저장소 루트"),
    inventory: Optional[Path] = typer.Option(None, help="inventory 경로"),
    as_json: bool = typer.Option(False, "--json", help="JSON 으로 출력"),
) -> None:
    """kubespray 가 다운로드할 모든 URL (바이너리/차트/repo) 을 출력."""
    tree = kubespray_meta.load_tree(kubespray_path.resolve(), inventory)
    urls = kubespray_meta.collect_download_urls(tree)
    if as_json:
        print(json.dumps(urls, indent=2))
        return
    for it in urls:
        print(it["url"])


@app.command("show")
def show(
    kubespray_path: Annotated[Path, typer.Argument(help="kubespray 저장소 루트")],
    inventory: Annotated[Optional[Path], typer.Option(help="inventory 경로")] = None,
) -> None:
    """파싱 결과(인벤토리/변수/이미지/URL)를 미리 봅니다."""
    tree = kubespray_meta.load_tree(kubespray_path.resolve(), inventory)
    console.print(f"[bold]kubespray version[/]: {tree.kubespray_version or '(unknown)'}")
    console.print(f"[bold]requires_ansible[/]: {tree.requires_ansible or '(unknown)'}")
    console.print(f"[bold]hosts[/]: {len(tree.hosts)}")
    for h in tree.hosts.values():
        console.print(f"  - {h.name}  ip={h.ansible_host} groups={h.groups}")
    console.print(f"[bold]groups[/]: {sorted(tree.groups.keys())}")
    versions = kubespray_meta.collect_versions(tree)
    console.print(f"[bold]versions[/]: {versions}")
    images = kubespray_meta.collect_image_refs(tree)
    console.print(f"[bold]images[/]: {len(images)}개")
    for it in images[:30]:
        console.print(f"  - {it['image']}")
    urls = kubespray_meta.collect_download_urls(tree)
    console.print(f"[bold]download urls[/]: {len(urls)}개")
    for it in urls[:30]:
        console.print(f"  - {it['url']}")


@app.command()
def diagnose(
    kubespray_path: Annotated[Path, typer.Argument(help="kubespray 저장소 루트")],
    config: Annotated[Optional[Path], typer.Option(help="YAML 설정 파일")] = None,
    inventory: Annotated[
        Optional[Path], typer.Option(help="inventory 경로 (config 보다 우선)")
    ] = None,
    only: Annotated[
        Optional[str], typer.Option(help="실행할 체크만 콤마로 (예: inventory,offline_images)")
    ] = None,
    skip: Annotated[Optional[str], typer.Option(help="제외할 체크")] = None,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="ansible-playbook --check 도 실행")
    ] = False,
    dry_run_limit: Annotated[
        Optional[str], typer.Option(help="--check 실행시 --limit 호스트")
    ] = None,
    json_out: Annotated[Optional[Path], typer.Option(help="JSON 리포트 경로")] = None,
    md_out: Annotated[Optional[Path], typer.Option(help="Markdown 리포트 경로")] = None,
    fail_on: Annotated[str, typer.Option(help="이 심각도 이상이면 exit 1")] = "error",
    quiet: Annotated[
        bool, typer.Option("--quiet", "-q", help="warn 미만 finding 은 콘솔 출력 생략")
    ] = False,
    strict_config: Annotated[
        bool,
        typer.Option("--strict-config", help="설정 파일에 알 수 없는 키가 있으면 즉시 실패"),
    ] = False,
) -> None:
    """설정과 인벤토리를 기반으로 모든 정적 점검을 실행합니다."""
    if fail_on not in SEVERITY_LEVELS:
        raise typer.BadParameter(f"--fail-on 은 {list(SEVERITY_LEVELS)} 중 하나여야 합니다")

    cfg: dict = _load_yaml(config) if config else {}

    if cfg:
        typos = _check_config_typos(cfg)
        if typos:
            for t in typos:
                console.print(f"[yellow]config 경고:[/] {t}")
            if strict_config:
                raise typer.Exit(code=2)

    root = kubespray_path.resolve()

    cfg_inv = (cfg.get("kubespray") or {}).get("inventory")
    inv_arg: Optional[Path] = inventory or (Path(cfg_inv) if cfg_inv else None)
    tree = kubespray_meta.load_tree(root, inv_arg)

    ctx: dict = {
        "tree": tree,
        "inventory_path": inv_arg,
        "offline_registry": (cfg.get("offline") or {}).get("registry"),
        "offline_files": (cfg.get("offline") or {}).get("files_mirror"),
        "upstream": cfg.get("upstream"),
        "ssh_targets": cfg.get("ssh_targets") or [],
        "viola_helm": cfg.get("viola_helm") or {},
        # 런타임 인프라 체크 섹션
        "apt_mirror": cfg.get("apt_mirror") or {},
        "helm_charts": cfg.get("helm_charts") or {},
        "minio": cfg.get("minio") or {},
        "viola_api": cfg.get("viola_api") or {},
        "haproxy_network": cfg.get("haproxy_network") or {},
        "node_preflight": cfg.get("node_preflight") or {},
    }

    selected = checks.available_checks()
    if only:
        wanted = {s.strip() for s in only.split(",") if s.strip()}
        selected = [c for c in selected if c in wanted]
    if skip:
        unwanted = {s.strip() for s in skip.split(",") if s.strip()}
        selected = [c for c in selected if c not in unwanted]

    report = PreflightReport(kubespray_path=str(root))
    report.context = {
        "tool_version": __version__,
        "config_file": str(config) if config else None,
        "inventory": str(inv_arg) if inv_arg else None,
        "selected_checks": selected,
        "kubespray_version": tree.kubespray_version,
        "requires_ansible": tree.requires_ansible,
    }

    console.log(
        f"kubespray={tree.kubespray_version or 'unknown'}, "
        f"requires_ansible={tree.requires_ansible or 'unknown'}, "
        f"hosts={len(tree.hosts)}"
    )

    for name in selected:
        console.log(f"running check: {name}")
        result = checks.REGISTRY[name](ctx)
        report.results.append(result)

    if dry_run:
        console.log("running ansible --check (this connects to nodes but makes no changes)")
        report.results.append(
            run_check_mode(
                root=root,
                inventory=Path(inv_arg) if inv_arg else tree.inventory_dir,
                limit=dry_run_limit,
            )
        )

    report.finished_at = datetime.now(timezone.utc)
    render_console(report, console, quiet=quiet)

    if json_out:
        write_json(report, json_out)
        console.log(f"json report written: {json_out}")
    if md_out:
        write_markdown(report, md_out)
        console.log(f"markdown report written: {md_out}")

    threshold = SEVERITY_LEVELS[fail_on]
    from .models import SEVERITY_ORDER

    if SEVERITY_ORDER[report.worst_severity] >= SEVERITY_ORDER[threshold]:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
