"""OSV scanning for Ubuntu Pro (ESM) targets and strict 'fixable' semantics."""

from __future__ import annotations

import json

import httpx
import pytest
import respx
from sqlalchemy import select

from app.connectors.linux_ssh import parse_ubuntu_pro_status
from app.models.models import SoftwareItem, Target, VulnerabilityFinding
from app.scanners.orchestrator import HybridScanOrchestrator
from app.scanners.osv import pro_ecosystem

ECO = "Ubuntu:24.04:LTS"
PRO = "Ubuntu:Pro:24.04:LTS"


def _advisory(vid: str, cve: str, entries: list[tuple[str, str, str | None]]) -> dict:
    affected = []
    for name, eco, fixed in entries:
        events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
        affected.append({"package": {"name": name, "ecosystem": eco}, "ranges": [{"type": "ECOSYSTEM", "events": events}]})
    return {"id": vid, "aliases": [cve], "summary": cve, "affected": affected,
            "severity": [{"type": "Ubuntu", "score": "medium"}]}


def _batch_responder(answers: dict[tuple[str, str], list[str]]):
    def handler(request: httpx.Request) -> httpx.Response:
        queries = json.loads(request.content)["queries"]
        results = []
        for q in queries:
            vids = answers.get((q["package"]["name"], q["package"]["ecosystem"]), [])
            results.append({"vulns": [{"id": v} for v in vids]} if vids else {})
        return httpx.Response(200, json={"results": results})
    return handler


async def _scan(db_session, test_settings, *, pro: bool, items: list[tuple[str, str, str | None]], answers, advisories):
    target = Target(name=f"u-{pro}-{len(items)}", target_type="linux_ssh",
                    os_info_json={"ubuntu_pro": {"attached": pro, "enabled_services": ["esm-apps", "esm-infra"]}} if pro else {})
    db_session.add(target)
    await db_session.flush()
    for name, ver, avail in items:
        db_session.add(SoftwareItem(target_id=target.id, name=name, version=ver, available_version=avail,
                                    ecosystem=ECO, source_type="os_package"))
    await db_session.commit()

    with respx.mock(assert_all_called=False) as mock:
        mock.post("https://api.osv.dev/v1/querybatch").mock(side_effect=_batch_responder(answers))
        for vid, body in advisories.items():
            mock.get(f"https://api.osv.dev/v1/vulns/{vid}").mock(return_value=httpx.Response(200, json=body))
        orch = HybridScanOrchestrator(test_settings, osv_enabled=True, trivy_enabled=False)
        async with httpx.AsyncClient() as client:
            run = await orch.scan_target(target, db_session, http_client=client)
    assert run.status == "completed", run.error_message
    rows = (await db_session.execute(
        select(VulnerabilityFinding).where(VulnerabilityFinding.target_id == target.id, VulnerabilityFinding.status == "open")
    )).scalars().all()
    return {r.cve_id: r for r in rows}


def test_pro_ecosystem_mapping() -> None:
    assert pro_ecosystem("Ubuntu:24.04:LTS") == "Ubuntu:Pro:24.04:LTS"
    assert pro_ecosystem("Ubuntu:Pro:24.04:LTS") is None
    assert pro_ecosystem("Debian:12") is None


def test_parse_ubuntu_pro_status() -> None:
    raw = json.dumps({"attached": True, "services": [
        {"name": "esm-apps", "status": "enabled"}, {"name": "fips", "status": "disabled"}, {"name": "livepatch", "status": "enabled"}]})
    assert parse_ubuntu_pro_status(raw) == {"attached": True, "enabled_services": ["esm-apps", "livepatch"]}
    assert parse_ubuntu_pro_status("") is None
    assert parse_ubuntu_pro_status("not json") is None


@pytest.mark.asyncio
async def test_pending_apt_upgrade_is_not_a_fix(db_session, test_settings) -> None:
    adv = {"UBUNTU-CVE-2026-1": _advisory("UBUNTU-CVE-2026-1", "CVE-2026-1", [("open-iscsi", ECO, None)])}
    found = await _scan(db_session, test_settings, pro=False,
                        items=[("open-iscsi", "2.1.9-3ubuntu5.4", "2.1.9-3ubuntu5.5")],
                        answers={("open-iscsi", ECO): ["UBUNTU-CVE-2026-1"]}, advisories=adv)
    assert found["CVE-2026-1"].fixed_version is None


@pytest.mark.asyncio
async def test_pro_target_sees_universe_esm_fix(db_session, test_settings) -> None:
    # universe package: no base-ecosystem advisory at all, Pro lists it with an ~esm fix
    adv = {"UBUNTU-CVE-2026-2": _advisory("UBUNTU-CVE-2026-2", "CVE-2026-2", [("7zip", PRO, "23.01+dfsg-11ubuntu0.1~esm1")])}
    answers = {("7zip", PRO): ["UBUNTU-CVE-2026-2"]}
    items = [("7zip", "23.01+dfsg-11", "23.01+dfsg-11ubuntu0.1~esm1")]

    without_pro = await _scan(db_session, test_settings, pro=False, items=items, answers=answers, advisories=adv)
    assert without_pro == {}

    with_pro = await _scan(db_session, test_settings, pro=True, items=items, answers=answers, advisories=adv)
    assert with_pro["CVE-2026-2"].fixed_version == "23.01+dfsg-11ubuntu0.1~esm1"


@pytest.mark.asyncio
async def test_pro_target_drops_cve_fixed_by_installed_esm_build(db_session, test_settings) -> None:
    # Base ecosystem still says "affected, no fix"; Pro lists the package but not for the installed ~esm build.
    adv = {"UBUNTU-CVE-2026-3": _advisory("UBUNTU-CVE-2026-3", "CVE-2026-3",
                                          [("busybox", ECO, None), ("busybox", PRO, "1:1.36.1-6ubuntu3.1~esm1")])}
    found = await _scan(db_session, test_settings, pro=True,
                        items=[("busybox", "1:1.36.1-6ubuntu3.1~esm1", None)],
                        answers={("busybox", ECO): ["UBUNTU-CVE-2026-3"]}, advisories=adv)
    assert "CVE-2026-3" not in found
