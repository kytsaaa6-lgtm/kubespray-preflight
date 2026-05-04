"""Parse a customised kubespray tree to extract everything we need.

We do NOT execute Ansible. We parse YAML directly to gather:

* inventory groups + hosts
* effective variables for each host (group_vars merged, with all/<group>/host_vars)
* the canonical version variables (kube_version, etcd_version, ...)
* container images that will be pulled (best-effort: scan defaults/main.yml and roles)
* binary download URLs the kubespray downloader role will use

Everything is best-effort and forgiving: a missing file or unusual layout
yields a Finding rather than a crash, so the tool keeps producing useful
output on customised forks.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

# kubespray well-known relative paths
DEFAULT_INVENTORY_DIRS = [
    "inventory/sample",
    "inventory/mycluster",
]
DOWNLOAD_DEFAULTS = "roles/kubespray-defaults/defaults/main/download.yml"
ALT_DOWNLOAD_DEFAULTS = [
    "roles/kubespray-defaults/defaults/main/main.yml",
    "roles/kubespray_defaults/defaults/main.yml",
    "roles/download/defaults/main.yml",
]
# Default-vars globs we slurp. Cover both spellings (hyphen vs underscore)
# kubespray uses across versions, plus etcd_defaults (>= 2.27).
KUBE_DEFAULTS_GLOBS = [
    "roles/kubespray-defaults/defaults/main/*.yml",
    "roles/kubespray-defaults/vars/main/*.yml",
    "roles/kubespray_defaults/defaults/main/*.yml",
    "roles/kubespray_defaults/vars/main/*.yml",
    "roles/etcd_defaults/defaults/main/*.yml",
    "roles/etcd-defaults/defaults/main/*.yml",
    "roles/download/defaults/main/*.yml",
]
# Backward-compat alias (one or two checks still import the old name).
KUBE_DEFAULTS_GLOB = KUBE_DEFAULTS_GLOBS[0]

# Important version vars we always want to surface
KEY_VERSION_VARS = [
    "kube_version",
    "etcd_version",
    "containerd_version",
    "docker_version",
    "crio_version",
    "runc_version",
    "calico_version",
    "cilium_version",
    "flannel_version",
    "kube_ovn_version",
    "coredns_version",
    "metrics_server_version",
    "helm_version",
    "cni_version",
    "nerdctl_version",
    "crictl_version",
    "kubeadm_version",
]


@dataclass
class HostEntry:
    name: str
    ansible_host: str | None = None
    ansible_user: str | None = None
    groups: list[str] = field(default_factory=list)


@dataclass
class KubesprayTree:
    root: Path
    inventory_dir: Path
    hosts: dict[str, HostEntry] = field(default_factory=dict)
    groups: dict[str, list[str]] = field(default_factory=dict)
    group_vars: dict[str, dict[str, Any]] = field(default_factory=dict)
    host_vars: dict[str, dict[str, Any]] = field(default_factory=dict)
    defaults: dict[str, Any] = field(default_factory=dict)
    kubespray_version: str | None = None
    requires_ansible: str | None = None

    def all_vars(self) -> dict[str, Any]:
        """Merged effective vars (defaults < group all < other groups)."""
        merged: dict[str, Any] = {}
        merged.update(self.defaults)
        if "all" in self.group_vars:
            merged.update(self.group_vars["all"])
        for name, vars_ in self.group_vars.items():
            if name == "all":
                continue
            merged.update(vars_)
        return merged


# ---------------------------------------------------------------------------
# YAML loading helpers
# ---------------------------------------------------------------------------


def _safe_load(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as fh:
            return yaml.safe_load(fh)
    except Exception:
        return None


def _load_dir_yaml(directory: Path) -> dict[str, Any]:
    """Merge all *.yml/*.yaml under a directory into one dict (file-name agnostic)."""
    out: dict[str, Any] = {}
    if not directory.exists():
        return out
    for p in sorted(directory.rglob("*.y*ml")):
        data = _safe_load(p)
        if isinstance(data, dict):
            out.update(data)
    return out


# ---------------------------------------------------------------------------
# Inventory parsing
# ---------------------------------------------------------------------------


def _parse_ini_inventory(path: Path) -> tuple[dict[str, HostEntry], dict[str, list[str]]]:
    hosts: dict[str, HostEntry] = {}
    groups: dict[str, list[str]] = {}
    current_group = "ungrouped"
    children_mode = False

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            children_mode = section.endswith(":children")
            current_group = section.split(":")[0]
            groups.setdefault(current_group, [])
            continue

        if children_mode:
            child = line.split()[0]
            groups.setdefault(current_group, []).append(f"@{child}")
            continue

        # host line: "host1 ansible_host=10.0.0.1 ansible_user=ubuntu"
        parts = line.split()
        name = parts[0]
        attrs: dict[str, str] = {}
        for tok in parts[1:]:
            if "=" in tok:
                k, v = tok.split("=", 1)
                attrs[k] = v
        hosts.setdefault(
            name,
            HostEntry(
                name=name,
                ansible_host=attrs.get("ansible_host"),
                ansible_user=attrs.get("ansible_user"),
            ),
        )
        groups.setdefault(current_group, []).append(name)

    # Resolve group children (@child references)
    resolved: dict[str, list[str]] = {}
    for g, members in groups.items():
        resolved[g] = []

        def expand(group_name: str, seen: set[str]) -> Iterable[str]:
            if group_name in seen:
                return []
            seen.add(group_name)
            out: list[str] = []
            for m in groups.get(group_name, []):
                if m.startswith("@"):
                    out.extend(expand(m[1:], seen))
                else:
                    out.append(m)
            return out

        resolved[g] = list(dict.fromkeys(expand(g, set())))

    # Backfill host -> groups
    for g, members in resolved.items():
        for h in members:
            hosts.setdefault(h, HostEntry(name=h))
            if g not in hosts[h].groups:
                hosts[h].groups.append(g)

    return hosts, resolved


def _parse_yaml_inventory(path: Path) -> tuple[dict[str, HostEntry], dict[str, list[str]]]:
    data = _safe_load(path) or {}
    hosts: dict[str, HostEntry] = {}
    groups: dict[str, list[str]] = {}

    def walk(group_name: str, node: dict) -> None:
        groups.setdefault(group_name, [])
        for hname, attrs in (node.get("hosts") or {}).items():
            attrs = attrs or {}
            hosts.setdefault(
                hname,
                HostEntry(
                    name=hname,
                    ansible_host=attrs.get("ansible_host"),
                    ansible_user=attrs.get("ansible_user"),
                ),
            )
            groups[group_name].append(hname)
            if group_name not in hosts[hname].groups:
                hosts[hname].groups.append(group_name)
        for child_name, child_node in (node.get("children") or {}).items():
            walk(child_name, child_node or {})
            groups[group_name].extend(groups.get(child_name, []))

    root = data.get("all") or {}
    walk("all", root)
    return hosts, groups


def parse_inventory(path: Path) -> tuple[dict[str, HostEntry], dict[str, list[str]]]:
    if path.is_dir():
        # Find inventory.ini / inventory.yaml / hosts / hosts.yaml
        # Also check group_vars/inventory.ini — some projects (e.g. viola-packaging)
        # place the real inventory there alongside the kubespray-default hosts.ini stub.
        candidates = [
            path / "inventory.ini",
            path / "group_vars" / "inventory.ini",
            path / "hosts.ini",
            path / "hosts",
            path / "inventory.yaml",
            path / "inventory.yml",
            path / "hosts.yaml",
            path / "hosts.yml",
        ]
        path = next((c for c in candidates if c.exists()), path)

    if path.suffix in {".yaml", ".yml"} or _looks_like_yaml(path):
        return _parse_yaml_inventory(path)
    return _parse_ini_inventory(path)


def _looks_like_yaml(path: Path) -> bool:
    try:
        head = path.read_text(encoding="utf-8", errors="replace").lstrip()
    except Exception:
        return False
    return head.startswith("all:") or head.startswith("---")


# ---------------------------------------------------------------------------
# group_vars / host_vars
# ---------------------------------------------------------------------------


def load_inventory_vars(inventory_dir: Path) -> tuple[dict[str, dict], dict[str, dict]]:
    """Return (group_vars_by_group, host_vars_by_host)."""
    gv_dir = inventory_dir / "group_vars"
    hv_dir = inventory_dir / "host_vars"

    group_vars: dict[str, dict] = {}
    if gv_dir.exists():
        for entry in gv_dir.iterdir():
            if entry.is_dir():
                group_vars[entry.name] = _load_dir_yaml(entry)
            elif entry.suffix in {".yml", ".yaml"}:
                data = _safe_load(entry) or {}
                if isinstance(data, dict):
                    group_vars[entry.stem] = data

    host_vars: dict[str, dict] = {}
    if hv_dir.exists():
        for entry in hv_dir.iterdir():
            if entry.is_dir():
                host_vars[entry.name] = _load_dir_yaml(entry)
            elif entry.suffix in {".yml", ".yaml"}:
                data = _safe_load(entry) or {}
                if isinstance(data, dict):
                    host_vars[entry.stem] = data

    return group_vars, host_vars


def load_kubespray_defaults(root: Path) -> dict[str, Any]:
    """Slurp kubespray's defaults/main yaml(s) for version/url variables.

    Walks every well-known glob (both ``kubespray-defaults`` and the
    underscore variant ``kubespray_defaults`` introduced around 2.27, plus
    ``etcd_defaults`` and ``download``) so that this works on customised
    forks regardless of which naming convention they happened to keep.
    """
    out: dict[str, Any] = {}
    candidates: list[Path] = []
    seen_paths: set[Path] = set()
    for glob_pat in KUBE_DEFAULTS_GLOBS:
        for p in root.glob(glob_pat):
            if p not in seen_paths:
                candidates.append(p)
                seen_paths.add(p)
    for rel in [DOWNLOAD_DEFAULTS, *ALT_DOWNLOAD_DEFAULTS]:
        p = root / rel
        if p.exists() and p not in seen_paths:
            candidates.append(p)
            seen_paths.add(p)
    for p in candidates:
        data = _safe_load(p)
        if isinstance(data, dict):
            for k, v in data.items():
                out.setdefault(k, v)
    return out


# ---------------------------------------------------------------------------
# High-level loader
# ---------------------------------------------------------------------------


def load_tree(root: Path, inventory: Path | None = None) -> KubesprayTree:
    inv_path = inventory or _autodetect_inventory(root)
    if inv_path is None:
        raise FileNotFoundError(
            f"inventory 폴더를 찾지 못했습니다. --inventory <path> 로 지정해 주세요. "
            f"기본 후보: {DEFAULT_INVENTORY_DIRS}"
        )
    inv_path = inv_path if inv_path.is_absolute() else (root / inv_path)
    hosts, groups = parse_inventory(inv_path)
    inv_dir = inv_path if inv_path.is_dir() else inv_path.parent
    group_vars, host_vars = load_inventory_vars(inv_dir)
    defaults = load_kubespray_defaults(root)
    return KubesprayTree(
        root=root,
        inventory_dir=inv_dir,
        hosts=hosts,
        groups=groups,
        group_vars=group_vars,
        host_vars=host_vars,
        defaults=defaults,
        kubespray_version=_detect_kubespray_version(root),
        requires_ansible=_detect_required_ansible(root),
    )


def _detect_kubespray_version(root: Path) -> str | None:
    for rel in ("VERSION", "Roles/version", "version"):
        p = root / rel
        if p.is_file():
            try:
                v = p.read_text(encoding="utf-8").strip().splitlines()[0]
                if v:
                    return v
            except Exception:
                pass
    setup_py = root / "setup.py"
    if setup_py.exists():
        try:
            text = setup_py.read_text(encoding="utf-8", errors="replace")
            m = re.search(r"version\s*=\s*['\"]([^'\"]+)['\"]", text)
            if m:
                return m.group(1)
        except Exception:
            pass
    galaxy = root / "galaxy.yml"
    if galaxy.exists():
        data = _safe_load(galaxy)
        if isinstance(data, dict) and "version" in data:
            return str(data["version"])
    return None


def _detect_required_ansible(root: Path) -> str | None:
    candidates = [
        root / "meta" / "runtime.yml",
        root / "meta" / "main.yml",
        root / "ansible_version.yml",
    ]
    for p in candidates:
        if p.is_file():
            data = _safe_load(p)
            if isinstance(data, dict):
                ra = data.get("requires_ansible") or data.get("required_ansible")
                if ra:
                    return str(ra)
    req = root / "requirements.txt"
    if req.is_file():
        try:
            for line in req.read_text(encoding="utf-8").splitlines():
                if line.lower().startswith("ansible"):
                    return line.strip()
        except Exception:
            pass
    return None


def _autodetect_inventory(root: Path) -> Path | None:
    for rel in DEFAULT_INVENTORY_DIRS:
        p = root / rel
        if p.exists():
            return p
    return None


# ---------------------------------------------------------------------------
# Variable rendering — best-effort Jinja2 subset for kubespray defaults
# ---------------------------------------------------------------------------
#
# We do NOT shell out to Ansible or Jinja2 (that would require an actual
# inventory + connection). Instead we handle the subset of Jinja that
# kubespray *actually* uses in its defaults/*.yml:
#
#   {{ var }}                          simple reference
#   {{ var | default('fallback') }}    default filter (string/bool/int literal)
#   {{ var | default(other_var) }}     default filter with var fallback
#   {{ var ~ '_suffix' }}              string concatenation
#   {{ var1 ~ var2 }}                  var concat
#   {{ var | upper / lower / trim }}   common string filters (ignored → var value)
#   {{ (var | int) + 1 }}             numeric expressions — yielded as-is
#
# Anything we can't resolve cleanly is left as the original {{ … }} token so
# it stays visible rather than silently disappearing.

_WS = r"\s*"
# Full {{ ... }} expression including optional filters
JINJA_EXPR = re.compile(r"\{\{(.+?)\}\}", re.DOTALL)

# Patterns for things we understand inside {{ }}
_VAR = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_DEFAULT_STR = re.compile(
    r"^([a-zA-Z_][a-zA-Z0-9_]*)\s*\|\s*default\s*\(\s*(?:'([^']*)'|\"([^\"]*)\"|([a-zA-Z_][a-zA-Z0-9_]*)|(true|false|True|False)|(-?[0-9]+(?:\.[0-9]+)?))\s*\)$"
)
_CONCAT = re.compile(r"^(.+?)\s*~\s*(.+)$")
_SIMPLE_FILTER = re.compile(
    r"^([a-zA-Z_][a-zA-Z0-9_]*)\s*\|(?:\s*[a-zA-Z_][a-zA-Z0-9_]*)+$"
)


def _resolve_expr(expr: str, ctx: dict[str, Any], depth: int) -> str | None:
    """Try to resolve a single Jinja expression body.  Returns None if we
    can't handle it (caller keeps the original {{ expr }} token)."""
    expr = expr.strip()
    if not expr:
        return None

    # Simple variable reference: {{ var }}
    if _VAR.match(expr):
        if expr in ctx:
            return render_var(ctx[expr], ctx, depth + 1)
        return None  # undefined — keep token

    # {{ var | default(...) }}
    m = _DEFAULT_STR.match(expr)
    if m:
        var, s1, s2, other_var, bool_val, num_val = m.groups()
        if var in ctx:
            val = ctx[var]
            if val is not None and val != "":
                return render_var(val, ctx, depth + 1)
        # var not set or empty — use default
        if s1 is not None:
            return s1
        if s2 is not None:
            return s2
        if other_var is not None:
            if other_var in ctx:
                return render_var(ctx[other_var], ctx, depth + 1)
            return other_var
        if bool_val is not None:
            return bool_val.lower()
        if num_val is not None:
            return num_val
        return ""

    # {{ a ~ b }} string concatenation — recurse on each part
    m2 = _CONCAT.match(expr)
    if m2:
        left_expr = m2.group(1).strip()
        right_expr = m2.group(2).strip()

        def _as_literal(e: str) -> str | None:
            if (e.startswith("'") and e.endswith("'")) or (
                e.startswith('"') and e.endswith('"')
            ):
                return e[1:-1]
            return None

        left = _as_literal(left_expr)
        if left is None:
            left = _resolve_expr(left_expr, ctx, depth + 1)
        right = _as_literal(right_expr)
        if right is None:
            right = _resolve_expr(right_expr, ctx, depth + 1)
        if left is not None and right is not None:
            return left + right
        return None

    # {{ var | upper | trim … }} — simple passthrough filters we ignore
    if _SIMPLE_FILTER.match(expr):
        var = expr.split("|")[0].strip()
        if var in ctx:
            return render_var(ctx[var], ctx, depth + 1)
        return None

    return None  # give up — keep original token


def render_var(value: Any, ctx: dict[str, Any], depth: int = 0) -> str:
    """Resolve Jinja2 variable references against a flat context dict.

    Handles:
    * ``{{ var }}``
    * ``{{ var | default('fallback') }}``
    * ``{{ var | default(other_var) }}``
    * ``{{ a ~ b }}`` string concatenation
    * Simple pass-through filters (``| lower``, ``| upper``, ``| trim``)
    """
    if depth > 12 or value is None:
        return str(value) if value is not None else ""
    s = str(value)

    def _replacer(m: re.Match) -> str:
        resolved = _resolve_expr(m.group(1), ctx, depth)
        return resolved if resolved is not None else m.group(0)

    return JINJA_EXPR.sub(_replacer, s)


def collect_image_refs(tree: KubesprayTree) -> list[dict[str, str]]:
    """Best-effort collect container image references from kubespray defaults.

    Looks for variable pairs like ``foo_image_repo`` + ``foo_image_tag``,
    or single ``*_image`` strings, and renders them with merged vars.
    Returns list of {var, image} dicts.
    """
    ctx = tree.all_vars()
    out: list[dict[str, str]] = []

    repo_vars = {k: v for k, v in ctx.items() if k.endswith("_image_repo") and isinstance(v, (str, int))}
    tag_vars = {k: v for k, v in ctx.items() if k.endswith("_image_tag") and isinstance(v, (str, int))}

    for repo_var, repo_val in repo_vars.items():
        prefix = repo_var.rsplit("_image_repo", 1)[0]
        tag_var = f"{prefix}_image_tag"
        if tag_var in tag_vars:
            repo = render_var(repo_val, ctx)
            tag = render_var(tag_vars[tag_var], ctx)
            if repo:
                out.append({"var": prefix, "image": f"{repo}:{tag}" if tag else repo})

    # single _image variables
    for k, v in ctx.items():
        if k.endswith("_image") and isinstance(v, (str, int)):
            rendered = render_var(v, ctx)
            if ":" in rendered or "/" in rendered:
                out.append({"var": k, "image": rendered})

    seen: set[str] = set()
    deduped: list[dict[str, str]] = []
    for item in out:
        if item["image"] in seen:
            continue
        seen.add(item["image"])
        deduped.append(item)
    return deduped


URL_VAR_SUFFIXES = (
    "_url",
    "_download_url",
    "_chart_url",
    "_chart_repo",
    "_repo_url",
    "_helm_repo",
)


def collect_download_urls(tree: KubesprayTree) -> list[dict[str, str]]:
    """Collect URLs (binary, chart, helm repo, …) referenced in defaults."""
    ctx = tree.all_vars()
    out: list[dict[str, str]] = []
    for k, v in ctx.items():
        if not isinstance(v, str):
            continue
        if not k.endswith(URL_VAR_SUFFIXES):
            continue
        rendered = render_var(v, ctx)
        if rendered.startswith("http://") or rendered.startswith("https://"):
            out.append({"var": k, "url": rendered})
    seen: set[str] = set()
    deduped: list[dict[str, str]] = []
    for item in out:
        if item["url"] in seen:
            continue
        seen.add(item["url"])
        deduped.append(item)
    return deduped


def collect_versions(tree: KubesprayTree) -> dict[str, str]:
    ctx = tree.all_vars()
    return {k: str(ctx[k]) for k in KEY_VERSION_VARS if k in ctx}
