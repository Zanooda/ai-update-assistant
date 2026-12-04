"""Tests for hybrid OSV.dev + Trivy CVE scanner and deduplication/resolution lifecycle."""

import json

import httpx
import pytest
import respx
from sqlalchemy import select

from app.models.models import SoftwareItem, Target, VulnerabilityFinding
from app.scanners.orchestrator import HybridScanOrchestrator
from app.scanners.trivy import parse_trivy_json


@pytest.mark.asyncio
async def test_osv_scanner_caches_and_resolves_fixed_cves(db_session, test_settings):
    target = Target(name="web-01", target_type="linux_ssh")
    db_session.add(target)
    await db_session.flush()

    pkg = SoftwareItem(
        target_id=target.id,
        name="openssl",
        version="3.0.11-1~deb12u2",
        ecosystem="Debian:12",
        source_type="os_package",
    )
    db_session.add(pkg)
    await db_session.commit()

    with respx.mock(assert_all_called=False) as mock:
        mock.post("https://api.osv.dev/v1/querybatch").mock(
            return_value=httpx.Response(200, json={"results": [{"vulns": [{"id": "DSA-5600-1"}]}]})
        )
        vuln_route = mock.get("https://api.osv.dev/v1/vulns/DSA-5600-1").mock(
            return_value=httpx.Response(
                200,
                json={
                    "id": "DSA-5600-1",
                    "aliases": ["CVE-2024-0727"],
                    "summary": "OpenSSL PKCS12 denial of service",
                    "database_specific": {"severity": "HIGH", "cvss_score": 7.5},
                    "affected": [
                        {
                            "package": {"name": "openssl", "ecosystem": "Debian:12"},
                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.0.13-1~deb12u1"}]}],
                        }
                    ],
                    "references": [{"url": "https://security-tracker.debian.org/tracker/CVE-2024-0727"}],
                },
            )
        )

        orch = HybridScanOrchestrator(test_settings, osv_enabled=True, trivy_enabled=False)
        async with httpx.AsyncClient() as client:
            run1 = await orch.scan_target(target, db_session, http_client=client)
            assert run1.status == "completed"
            assert run1.high_count == 1
            assert vuln_route.call_count == 1

            # Second scan should hit DB VulnCache and NOT re-fetch /vulns/DSA-5600-1
            run2 = await orch.scan_target(target, db_session, http_client=client)
            assert run2.high_count == 1
            assert vuln_route.call_count == 1

        findings = (
            await db_session.execute(select(VulnerabilityFinding).where(VulnerabilityFinding.target_id == target.id))
        ).scalars().all()
        assert len(findings) == 1
        assert findings[0].cve_id == "CVE-2024-0727"
        assert findings[0].fixed_version == "3.0.13-1~deb12u1"
        assert findings[0].status == "open"

        # Simulate package upgraded and no longer vulnerable -> CVE automatically marked resolved!
        mock.post("https://api.osv.dev/v1/querybatch").mock(
            return_value=httpx.Response(200, json={"results": [{}]})
        )
        async with httpx.AsyncClient() as client:
            run3 = await orch.scan_target(target, db_session, http_client=client)
            assert run3.high_count == 0

        await db_session.refresh(findings[0])
        assert findings[0].status == "resolved"
        assert findings[0].resolved_at is not None


def test_trivy_json_parser():
    sample = json.dumps(
        {
            "Results": [
                {
                    "Target": "nginx:1.25.3-alpine (alpine 3.19.0)",
                    "Type": "alpine",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-25062",
                            "PkgName": "libxml2",
                            "InstalledVersion": "2.11.6-r0",
                            "FixedVersion": "2.11.7-r0",
                            "Severity": "CRITICAL",
                            "Title": "libxml2 use-after-free",
                            "CVSS": {"nvd": {"V3Score": 9.1}},
                            "References": ["https://nvd.nist.gov/vuln/detail/CVE-2024-25062"],
                        }
                    ],
                }
            ]
        }
    )
    parsed = parse_trivy_json(sample, image_ref="nginx:1.25.3-alpine")
    assert len(parsed) == 1
    assert parsed[0].cve_id == "CVE-2024-25062"
    assert parsed[0].severity == "CRITICAL"
    assert parsed[0].cvss_score == 9.1
    assert parsed[0].source_engine == "trivy"
    assert "nginx:1.25.3-alpine" in parsed[0].package_name


@pytest.mark.asyncio
async def test_osv_source_package_dedup_and_large_batch_chunking(db_session, test_settings):
    target = Target(name="ubuntu-host", target_type="linux_ssh")
    db_session.add(target)
    await db_session.flush()

    # Multiple binary packages sharing the same source_package should collapse into 1 query & 1 finding per CVE
    for bin_name in ("linux-image-generic", "linux-headers-generic", "linux-modules-generic"):
        db_session.add(
            SoftwareItem(
                target_id=target.id,
                name=bin_name,
                version="7.0.0-44",
                ecosystem="Ubuntu:26.04",
                source_type="os_package",
                metadata_json={"source_package": "linux"},
            )
        )
    await db_session.commit()

    # Return 450 unique vuln IDs (> SQL_IN_CHUNK_SIZE=400) to verify chunked cache lookup & fetch capping
    many_vulns = [{"id": f"UBUNTU-CVE-2025-{10000 + i}"} for i in range(450)]
    with respx.mock(assert_all_called=False) as mock:
        batch_route = mock.post("https://api.osv.dev/v1/querybatch").mock(
            return_value=httpx.Response(200, json={"results": [{"vulns": many_vulns}]})
        )

        def _dynamic_vuln(request: httpx.Request) -> httpx.Response:
            vid = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(
                200,
                json={
                    "id": vid,
                    "severity": [
                        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "source": "NVD"},
                        {"type": "Ubuntu", "score": "high", "source": "SELF"},
                    ],
                    "summary": f"Kernel issue {vid}",
                },
            )

        mock.get(url__regex=r"https://api\.osv\.dev/v1/vulns/.*").mock(side_effect=_dynamic_vuln)

        orch = HybridScanOrchestrator(test_settings, osv_enabled=True, trivy_enabled=False)
        async with httpx.AsyncClient() as client:
            run = await orch.scan_target(target, db_session, http_client=client)
            assert run.status == "completed"
            assert batch_route.call_count == 1  # Deduplicated to 1 query for source_package="linux"
            assert run.high_count == 250  # Top 250 enriched with CVSS/Ubuntu severity
            total = run.critical_count + run.high_count + run.medium_count + run.low_count + run.unknown_count
            assert total == 450


def test_extract_fixed_version_matches_exact_release_only():
    from app.scanners.osv import _extract_fixed_version

    advisory = {
        "id": "UBUNTU-CVE-2026-100075",
        "affected": [
            {
                "package": {"name": "linux", "ecosystem": "Ubuntu:22.04:LTS"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "5.15.0-202.212"}]}],
            },
            {
                "package": {"name": "linux", "ecosystem": "Ubuntu:Pro:24.04:LTS"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "6.8.0-151.151+fips1"}]}],
            },
            {
                "package": {"name": "linux", "ecosystem": "Ubuntu:26.04:LTS"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "7.0.0-42.42"}]}],
            },
        ],
    }
    assert _extract_fixed_version(advisory, "linux", "Ubuntu:26.04") == "7.0.0-42.42"
    assert _extract_fixed_version(advisory, "linux", "Ubuntu:26.04:LTS") == "7.0.0-42.42"
    assert _extract_fixed_version(advisory, "linux", "Ubuntu:22.04:LTS") == "5.15.0-202.212"
    # Must NOT leak Ubuntu:22.04 or Ubuntu:Pro:24.04 fix into Ubuntu:24.04:LTS
    assert _extract_fixed_version(advisory, "linux", "Ubuntu:24.04:LTS") is None


def test_inactive_fallback_kernel_packages_skipped_after_reboot():
    from app.scanners.osv import extract_running_kernel_abi, is_inactive_kernel_package

    abi = extract_running_kernel_abi("Linux web 7.0.0-44-generic #44-Ubuntu SMP x86_64 GNU/Linux")
    assert abi == "7.0.0-44"

    old_img = SoftwareItem(
        target_id="t1", name="linux-image-6.8.0-151-generic", version="6.8.0-151.151", ecosystem="Ubuntu:26.04:LTS"
    )
    old_mods = SoftwareItem(
        target_id="t1", name="linux-modules-6.8.0-151-generic", version="6.8.0-151.151", ecosystem="Ubuntu:26.04:LTS"
    )
    cur_img = SoftwareItem(
        target_id="t1", name="linux-image-7.0.0-44-generic", version="7.0.0-44.44", ecosystem="Ubuntu:26.04:LTS"
    )
    meta_pkg = SoftwareItem(
        target_id="t1", name="linux-generic", version="7.0.0-44.44", ecosystem="Ubuntu:26.04:LTS"
    )

    # After rebooting into 7.0.0-44: retained 6.8.0-151 fallback kernel is skipped, 7.0.0-44 is scanned
    assert is_inactive_kernel_package(old_img, abi) is True
    assert is_inactive_kernel_package(old_mods, abi) is True
    assert is_inactive_kernel_package(cur_img, abi) is False
    assert is_inactive_kernel_package(meta_pkg, abi) is False

    # Before reboot (still running 6.8.0-151): 6.8.0-151 IS still scanned so CVEs remain open until reboot
    assert is_inactive_kernel_package(old_img, "6.8.0-151") is False
    assert is_inactive_kernel_package(cur_img, "6.8.0-151") is True


def test_trivy_container_fixable_requires_newer_image_version():
    from app.connectors.registry_updates import _split_image_repo
    from app.scanners.trivy import parse_trivy_json

    assert _split_image_repo("docker.io/postgres") == ("docker.io", "library/postgres")
    assert _split_image_repo("registry.k8s.io/ingress-nginx/controller") == (
        "registry.k8s.io",
        "ingress-nginx/controller",
    )

    trivy_raw = json.dumps(
        {
            "Results": [
                {
                    "Type": "alpine",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-11111",
                            "PkgName": "openssl",
                            "InstalledVersion": "3.5.0-r0",
                            "FixedVersion": "3.5.0-r1",
                            "Severity": "HIGH",
                            "Title": "OpenSSL vuln",
                        }
                    ],
                }
            ]
        }
    )

    # No newer upstream image tag -> NOT fixable (even though inner alpine pkg has a fix)
    no_img_update = parse_trivy_json(
        trivy_raw,
        image_ref="nginx:1.29-alpine",
        installed_image_tag="1.29-alpine",
        available_image_tag=None,
    )
    assert len(no_img_update) == 1
    assert no_img_update[0].installed_version == "1.29-alpine"
    assert no_img_update[0].fixed_version is None
    assert "no newer image tag available" in no_img_update[0].summary

    # Newer upstream image tag exists -> fixable with the target image version!
    with_img_update = parse_trivy_json(
        trivy_raw,
        image_ref="goharbor/harbor-core:v2.11.0",
        installed_image_tag="v2.11.0",
        available_image_tag="v2.16.0",
    )
    assert len(with_img_update) == 1
    assert with_img_update[0].installed_version == "v2.11.0"
    assert with_img_update[0].fixed_version == "v2.16.0"
    assert "openssl 3.5.0-r0 → 3.5.0-r1" in with_img_update[0].summary


@pytest.mark.asyncio
async def test_trivy_prefers_helm_chart_update_over_raw_image_tag():
    from app.scanners.trivy import TrivyScanner

    helm_item = SoftwareItem(
        target_id="k1",
        name="harbor/harbor",
        version="2.3.5",
        available_version="1.19.4",
        ecosystem="HelmChart",
        source_type="helm_release",
        metadata_json={
            "namespace": "harbor",
            "release_name": "harbor",
            "available_app_version": "2.15.4",
        },
    )
    img_item = SoftwareItem(
        target_id="k1",
        name="goharbor/harbor-core",
        version="v2.11.0",
        available_version="v2.16.0",  # Raw Docker Hub tag ahead of Helm chart
        ecosystem="DockerImage",
        source_type="k8s_workload",
        metadata_json={
            "namespace": "harbor",
            "image": "goharbor/harbor-core:v2.11.0",
            "managed_by": "helm",
            "helm_release": "harbor",
        },
    )
    manual_item = SoftwareItem(
        target_id="k1",
        name="docker.io/vaultwarden/server",
        version="1.37.3",
        available_version="1.37.5",
        ecosystem="DockerImage",
        source_type="k8s_workload",
        metadata_json={
            "namespace": "vault",
            "image": "docker.io/vaultwarden/server:1.37.3",
            "managed_by": "manual",
        },
    )
    scanner = TrivyScanner()
    targets = await scanner._resolve_image_upgrade_targets(
        [helm_item, img_item, manual_item],
        [
            ("goharbor/harbor-core:v2.11.0", img_item),
            ("docker.io/vaultwarden/server:1.37.3", manual_item),
        ],
        db=None,
    )
    assert targets["goharbor/harbor-core:v2.11.0"] == "chart 1.19.4 (app 2.15.4)"
    assert targets["docker.io/vaultwarden/server:1.37.3"] == "1.37.5"
