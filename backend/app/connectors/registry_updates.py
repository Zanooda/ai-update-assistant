"""Best-effort container registry tag update checker (Docker Hub, GHCR, Quay) and lockfile parsers."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

import httpx

from app.connectors.base import DiscoveredSoftware

_SEMVER_TAG_RE = re.compile(r"^v?(\d+)\.(\d+)(?:\.(\d+))?(.*)$")
_WWW_AUTH_PARAM_RE = re.compile(r'(\w+)="([^"]*)"')


def _strip_digest(tag: str) -> str:
    return tag.split("@", 1)[0].strip()


def parse_semver_tag(tag: str) -> tuple[tuple[int, int, int], str, bool] | None:
    """Parse a tag like '1.25.3-alpine' -> ((1, 25, 3), '-alpine', has_v_prefix)."""
    clean = _strip_digest(tag)
    m = _SEMVER_TAG_RE.match(clean)
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
    suffix = m.group(4) or ""
    # Skip sha/date-like huge numbers or rc/alpha/beta prereleases when picking upgrade targets
    if major > 2000 or any(
        pre in suffix.lower()
        for pre in ("alpha", "beta", "rc", "dev", "nightly", "snapshot", "debug", "test", "arm64", "amd64", "ppc64", "s390x")
    ):
        return None
    return ((major, minor, patch), suffix, clean.startswith("v"))


def find_newer_semver_tag(current_tag: str, available_tags: list[str]) -> str | None:
    """Return the highest newer semver tag matching the same suffix (e.g. '-alpine')."""
    parsed_cur = parse_semver_tag(current_tag)
    if not parsed_cur:
        return None
    cur_ver, cur_suffix, _ = parsed_cur
    best_ver = cur_ver
    best_tag: str | None = None

    for candidate in available_tags:
        p = parse_semver_tag(candidate)
        if not p:
            continue
        ver, suffix, _ = p
        if suffix != cur_suffix:
            continue
        if ver > best_ver:
            best_ver = ver
            best_tag = candidate
    return best_tag


def _split_image_repo(image_name: str) -> tuple[str, str]:
    """Return (registry_host, repository_path) for a Docker image name without tag."""
    parts = image_name.strip().split("/")
    if len(parts) == 1:
        return "registry-1.docker.io", f"library/{parts[0]}"
    if "." in parts[0] or ":" in parts[0] or parts[0] == "localhost":
        reg = parts[0]
        repo = "/".join(parts[1:])
        if reg in ("docker.io", "registry-1.docker.io", "index.docker.io") and "/" not in repo:
            repo = f"library/{repo}"
        return reg, repo
    return "registry-1.docker.io", image_name


async def _fetch_oci_v2_tags(client: httpx.AsyncClient, registry: str, repo: str) -> list[str]:
    """Generic OCI Distribution v2 tag listing with automatic WWW-Authenticate Bearer token flow."""
    url = f"https://{registry}/v2/{repo}/tags/list"
    r = await client.get(url, params={"n": 150})
    if r.status_code == 401:
        www_auth = r.headers.get("www-authenticate") or ""
        if www_auth.lower().startswith("bearer "):
            params = dict(_WWW_AUTH_PARAM_RE.findall(www_auth))
            realm = params.get("realm")
            if realm:
                tok_params: dict[str, str] = {}
                if params.get("service"):
                    tok_params["service"] = params["service"]
                if params.get("scope"):
                    tok_params["scope"] = params["scope"]
                tok_r = await client.get(realm, params=tok_params)
                if tok_r.status_code == 200:
                    tdata = tok_r.json()
                    tok = tdata.get("token") or tdata.get("access_token")
                    if tok:
                        r = await client.get(
                            url,
                            headers={"Authorization": f"Bearer {tok}"},
                            params={"n": 150},
                        )
    if r.status_code == 200:
        return [str(t) for t in (r.json().get("tags") or []) if t]
    return []


async def fetch_tags_for_image(client: httpx.AsyncClient, image_name: str) -> list[str]:
    """Fetch available tags for a container image repo across Docker Hub, Quay, GHCR, k8s.io, and OCI v2."""
    registry, repo = _split_image_repo(image_name)
    try:
        if registry in ("registry-1.docker.io", "docker.io", "index.docker.io"):
            r = await client.get(
                f"https://hub.docker.com/v2/repositories/{repo}/tags",
                params={"page_size": 100, "ordering": "last_updated"},
            )
            if r.status_code == 200:
                return [str(x["name"]) for x in (r.json().get("results") or []) if x.get("name")]
        elif registry == "quay.io":
            r = await client.get(
                f"https://quay.io/api/v1/repository/{repo}/tag/",
                params={"limit": 100, "onlyActiveTags": "true"},
            )
            if r.status_code == 200:
                return [str(x["name"]) for x in (r.json().get("tags") or []) if x.get("name")]
        else:
            # Handles ghcr.io, registry.k8s.io, gcr.io, lscr.io, mcr.microsoft.com, Oracle, Harbor, etc.
            return await _fetch_oci_v2_tags(client, registry, repo)
    except Exception:
        pass
    return []


async def enrich_container_image_updates(
    items: list[DiscoveredSoftware],
    *,
    max_images: int = 80,
    http_client: httpx.AsyncClient | None = None,
) -> None:
    """Populate `available_version` for semver-tagged container images (best-effort)."""
    image_items = [
        it
        for it in items
        if it.ecosystem == "DockerImage" and it.version and parse_semver_tag(it.version) is not None
    ]
    unique_repos = list(dict.fromkeys(it.name for it in image_items))[:max_images]
    if not unique_repos:
        return

    owns = http_client is None
    client = http_client or httpx.AsyncClient(timeout=5.0, follow_redirects=True)
    try:
        sem = asyncio.Semaphore(10)

        async def _get(repo_name: str) -> tuple[str, list[str]]:
            async with sem:
                return repo_name, await fetch_tags_for_image(client, repo_name)

        results = await asyncio.gather(*(_get(r) for r in unique_repos))
        tags_by_repo = dict(results)

        for it in image_items:
            tags = tags_by_repo.get(it.name) or []
            if not tags:
                continue
            newer = find_newer_semver_tag(it.version, tags)
            if newer:
                it.available_version = newer
    finally:
        if owns:
            await client.aclose()


def parse_requirements_txt(content: str, file_path: str) -> list[DiscoveredSoftware]:
    items: list[DiscoveredSoftware] = []
    for line in content.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+!]+)", line)
        if m:
            items.append(
                DiscoveredSoftware(
                    name=m.group(1),
                    version=m.group(2),
                    ecosystem="PyPI",
                    source_type="app_dependency",
                    metadata={"lockfile": file_path},
                )
            )
    return items[:150]


def parse_package_lock_json(content: str, file_path: str) -> list[DiscoveredSoftware]:
    items: list[DiscoveredSoftware] = []
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return items
    seen: set[tuple[str, str]] = set()
    packages: dict[str, Any] = data.get("packages") or {}
    for pkg_path, info in packages.items():
        if not pkg_path or not isinstance(info, dict):
            continue
        ver = info.get("version")
        if not ver:
            continue
        name = pkg_path.split("node_modules/")[-1]
        if not name or (name, str(ver)) in seen:
            continue
        seen.add((name, str(ver)))
        items.append(
            DiscoveredSoftware(
                name=name,
                version=str(ver),
                ecosystem="npm",
                source_type="app_dependency",
                metadata={"lockfile": file_path},
            )
        )
        if len(items) >= 150:
            break
    return items


def parse_go_mod(content: str, file_path: str) -> list[DiscoveredSoftware]:
    items: list[DiscoveredSoftware] = []
    in_require = False
    for raw in content.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if line.startswith("require ") and "(" not in line:
            line = line[len("require ") :].strip()
            parts = line.split()
        elif in_require:
            parts = line.split()
        else:
            continue
        if len(parts) >= 2 and parts[1].startswith("v"):
            items.append(
                DiscoveredSoftware(
                    name=parts[0],
                    version=parts[1].lstrip("v"),
                    ecosystem="Go",
                    source_type="app_dependency",
                    metadata={"lockfile": file_path},
                )
            )
            if len(items) >= 150:
                break
    return items
