"""SSRF-safe internet documentation & release-notes lookup tools for the AI upgrade agent."""

from __future__ import annotations

import asyncio
import html
import ipaddress
import json
import re
import socket
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

_USER_AGENT = "UpdateAssistant-DocsLookup/1.0 (+https://github.com/Zanooda/ai-update-assistant)"
_BLOCKED_HOSTNAMES = frozenset({"localhost", "metadata.google.internal", "metadata"})


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


async def validate_public_url(url: str) -> str:
    """Validate that `url` uses http(s) and resolves exclusively to public internet IP addresses."""
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// URLs are allowed.")
    host = (parsed.hostname or "").strip().lower()
    if not host or host in _BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError(f"Blocked non-public hostname: {host or '<empty>'}")

    # Direct IP literal check
    try:
        ipaddress.ip_address(host)
        if not _is_public_ip(host):
            raise ValueError(f"Blocked non-public IP address: {host}")
        return parsed.geturl()
    except ValueError as exc:
        if "Blocked non-public" in str(exc):
            raise

    loop = asyncio.get_running_loop()
    try:
        infos = await loop.run_in_executor(None, socket.getaddrinfo, host, parsed.port or 443, 0, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{host}': {exc}") from exc

    ips = {info[4][0] for info in infos if info and info[4]}
    if not ips:
        raise ValueError(f"No DNS records found for '{host}'")
    for ip_str in ips:
        if not _is_public_ip(ip_str):
            raise ValueError(f"Blocked non-public resolved IP {ip_str} for '{host}'")
    return parsed.geturl()


def html_to_readable_text(raw_html: str) -> str:
    """Strip scripts/styles/navigation noise and convert HTML documentation into clean readable text."""
    s = re.sub(r"(?is)<(script|style|noscript|svg|nav|footer|aside)[^>]*>.*?</\1>", " ", raw_html)
    # Preserve basic structure for headings, paragraphs, list items, and code blocks
    s = re.sub(r"(?is)<(h[1-6])[^>]*>(.*?)</\1>", r"\n\n## \2\n", s)
    s = re.sub(r"(?is)<(pre|code)[^>]*>(.*?)</\1>", r"\n`\2`\n", s)
    s = re.sub(r"(?is)<li[^>]*>", "\n- ", s)
    s = re.sub(r"(?is)<(p|div|br|tr|section|article)[^>]*>", "\n", s)
    s = re.sub(r"(?is)<[^>]+>", " ", s)
    s = html.unescape(s)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in s.splitlines()]
    cleaned: list[str] = []
    blank = False
    for ln in lines:
        if not ln:
            if not blank and cleaned:
                cleaned.append("")
            blank = True
        else:
            cleaned.append(ln)
            blank = False
    return "\n".join(cleaned).strip()


async def fetch_vendor_docs(
    url: str,
    *,
    max_chars: int = 12000,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Fetch a public vendor documentation / changelog / GitHub releases URL with SSRF protection."""
    current_url = await validate_public_url(url)
    owns = http_client is None
    client = http_client or httpx.AsyncClient(
        timeout=httpx.Timeout(15.0, connect=8.0),
        headers={"User-Agent": _USER_AGENT, "Accept": "text/html,application/json,text/plain,text/markdown;q=0.9,*/*;q=0.5"},
        follow_redirects=False,
    )
    try:
        resp: httpx.Response | None = None
        for _ in range(5):
            resp = await client.get(current_url)
            if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("location"):
                next_url = urljoin(current_url, resp.headers["location"])
                current_url = await validate_public_url(next_url)
                continue
            break
        assert resp is not None
        if resp.status_code >= 400:
            return {"ok": False, "url": current_url, "status_code": resp.status_code, "error": f"HTTP {resp.status_code}"}

        ctype = (resp.headers.get("content-type") or "").lower()
        body_raw = resp.text[:400_000]

        if "application/json" in ctype:
            try:
                parsed = json.loads(body_raw)
                # Format GitHub releases list concisely when fetching /releases
                if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict) and "tag_name" in parsed[0]:
                    parts = []
                    for rel in parsed[:12]:
                        tag = rel.get("tag_name") or rel.get("name") or ""
                        pub = str(rel.get("published_at") or "")[:10]
                        body = str(rel.get("body") or "")[:1500].strip()
                        parts.append(f"### {tag} ({pub})\n{body}")
                    content = "\n\n".join(parts)
                else:
                    content = json.dumps(parsed, indent=2)
            except Exception:
                content = body_raw
        elif "text/html" in ctype or "<html" in body_raw[:500].lower():
            content = html_to_readable_text(body_raw)
        else:
            content = body_raw.strip()

        truncated = len(content) > max_chars
        return {
            "ok": True,
            "url": current_url,
            "status_code": resp.status_code,
            "truncated": truncated,
            "content": content[:max_chars],
        }
    except Exception as exc:
        return {"ok": False, "url": current_url, "error": str(exc)}
    finally:
        if owns:
            await client.aclose()


async def search_vendor_docs(
    query: str,
    *,
    max_results: int = 6,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Search public web documentation for upgrade/migration guides (via DuckDuckGo HTML, no API key required)."""
    q = (query or "").strip()
    if not q:
        return {"ok": False, "error": "Empty search query"}

    owns = http_client is None
    client = http_client or httpx.AsyncClient(
        timeout=httpx.Timeout(12.0, connect=6.0),
        headers={"User-Agent": _USER_AGENT},
        follow_redirects=True,
    )
    try:
        resp = await client.get("https://html.duckduckgo.com/html/", params={"q": q})
        if resp.status_code != 200:
            return {"ok": False, "query": q, "error": f"Search HTTP {resp.status_code}"}
        text = resp.text
        # Parse DuckDuckGo HTML result links & snippets
        link_matches = re.findall(
            r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
            text,
            flags=re.DOTALL | re.IGNORECASE,
        )
        snippet_matches = re.findall(
            r'<a[^>]+class="result__snippet"[^>]*>(.*?)</a>|<div[^>]+class="result__snippet"[^>]*>(.*?)</div>',
            text,
            flags=re.DOTALL | re.IGNORECASE,
        )
        results: list[dict[str, str]] = []
        for idx, (href, raw_title) in enumerate(link_matches[:max_results]):
            # Unwrap DDG redirect parameter `uddg=` when present
            clean_url = html.unescape(href)
            m = re.search(r"uddg=([^&]+)", clean_url)
            if m:
                from urllib.parse import unquote

                clean_url = unquote(m.group(1))
            title = html.unescape(re.sub(r"<[^>]+>", "", raw_title)).strip()
            raw_snip = ""
            if idx < len(snippet_matches):
                raw_snip = snippet_matches[idx][0] or snippet_matches[idx][1] or ""
            snippet = html.unescape(re.sub(r"<[^>]+>", "", raw_snip)).strip()
            results.append({"title": title, "url": clean_url, "snippet": snippet[:300]})

        return {"ok": True, "query": q, "results": results}
    except Exception as exc:
        return {"ok": False, "query": q, "error": str(exc)}
    finally:
        if owns:
            await client.aclose()
