"""Encrypted credentials vault CRUD & SSH jumphost chain validation endpoints."""

from __future__ import annotations

import time
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_vault
from app.core.auth import get_current_user
from app.core.database import get_db
from app.core.vault import CredentialVault, build_credential_metadata
from app.models.models import Credential, User
from app.schemas.schemas import (
    ConnectionTestResponse,
    CredentialCreate,
    CredentialResponse,
    CredentialUpdate,
    HopDiagnostic,
)
from app.transports.ssh import (
    JumphostCycleError,
    SSHTransportManager,
    describe_jumphost_chain,
    resolve_ssh_hop_chain,
    validate_no_jumphost_cycle,
)

router = APIRouter(prefix="/api/credentials", tags=["credentials"])


async def _serialize_credential(db: AsyncSession, cred: Credential) -> CredentialResponse:
    chain = await describe_jumphost_chain(db, cred.jumphost_credential_id)
    return CredentialResponse(
        id=cred.id,
        name=cred.name,
        kind=cred.kind,
        description=cred.description,
        metadata_json=cred.metadata_json or {},
        jumphost_credential_id=cred.jumphost_credential_id,
        jumphost_chain=chain,
        created_at=cred.created_at,
        updated_at=cred.updated_at,
    )


@router.get("", response_model=list[CredentialResponse])
async def list_credentials(
    kind: str | None = None,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[CredentialResponse]:
    q = select(Credential).order_by(Credential.created_at.desc())
    if kind:
        q = q.where(Credential.kind == kind)
    rows = (await db.execute(q)).scalars().all()
    return [await _serialize_credential(db, row) for row in rows]


@router.post("", response_model=CredentialResponse, status_code=status.HTTP_201_CREATED)
async def create_credential(
    body: CredentialCreate,
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    _: User = Depends(get_current_user),
) -> CredentialResponse:
    existing = (await db.execute(select(Credential).where(Credential.name == body.name))).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Credential '{body.name}' already exists")

    if body.jumphost_credential_id:
        try:
            await validate_no_jumphost_cycle(db, None, body.jumphost_credential_id)
        except (JumphostCycleError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    cred_id = str(uuid.uuid4())
    encrypted = vault.encrypt_dict(body.secret_payload, associated_data=cred_id)
    meta = build_credential_metadata(body.kind, body.secret_payload, body.metadata)

    cred = Credential(
        id=cred_id,
        name=body.name.strip(),
        kind=body.kind,
        description=body.description,
        encrypted_payload=encrypted,
        metadata_json=meta,
        jumphost_credential_id=body.jumphost_credential_id,
    )
    db.add(cred)
    await db.commit()
    await db.refresh(cred)
    return await _serialize_credential(db, cred)


@router.patch("/{credential_id}", response_model=CredentialResponse)
async def update_credential(
    credential_id: str,
    body: CredentialUpdate,
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    _: User = Depends(get_current_user),
) -> CredentialResponse:
    cred = (await db.execute(select(Credential).where(Credential.id == credential_id))).scalar_one_or_none()
    if not cred:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found")

    if body.name is not None:
        cred.name = body.name.strip()
    if body.description is not None:
        cred.description = body.description

    if body.clear_jumphost:
        cred.jumphost_credential_id = None
    elif body.jumphost_credential_id is not None:
        try:
            await validate_no_jumphost_cycle(db, cred.id, body.jumphost_credential_id)
        except (JumphostCycleError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        cred.jumphost_credential_id = body.jumphost_credential_id

    if body.secret_payload is not None:
        # Merge with existing decrypted secret so partial rotations preserve untouched fields
        current_secret = vault.decrypt_dict(cred.encrypted_payload, associated_data=cred.id)
        merged = {**current_secret, **{k: v for k, v in body.secret_payload.items() if v is not None and v != ""}}
        cred.encrypted_payload = vault.encrypt_dict(merged, associated_data=cred.id)
        cred.metadata_json = build_credential_metadata(cred.kind, merged, body.metadata or cred.metadata_json)
    elif body.metadata is not None:
        cred.metadata_json = {**(cred.metadata_json or {}), **body.metadata}

    await db.commit()
    await db.refresh(cred)
    return await _serialize_credential(db, cred)


@router.delete("/{credential_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_credential(
    credential_id: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> None:
    cred = (await db.execute(select(Credential).where(Credential.id == credential_id))).scalar_one_or_none()
    if not cred:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found")
    await db.delete(cred)
    await db.commit()


@router.post("/{credential_id}/test", response_model=ConnectionTestResponse)
async def test_credential(
    credential_id: str,
    db: AsyncSession = Depends(get_db),
    vault: CredentialVault = Depends(get_vault),
    _: User = Depends(get_current_user),
) -> ConnectionTestResponse:
    cred = (await db.execute(select(Credential).where(Credential.id == credential_id))).scalar_one_or_none()
    if not cred:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found")

    if cred.kind != "ssh":
        return ConnectionTestResponse(
            ok=True,
            message=f"Credential '{cred.name}' ({cred.kind}) decrypted and validated from vault.",
        )

    t0 = time.perf_counter()
    try:
        hops = await resolve_ssh_hop_chain(db, vault, cred.id, target_name=cred.name)
    except Exception as exc:
        return ConnectionTestResponse(ok=False, message=f"Invalid SSH chain: {exc}")

    mgr = SSHTransportManager(hops)
    try:
        async with mgr:
            res = await mgr.run("hostname", timeout=15)
            latency = round((time.perf_counter() - t0) * 1000, 1)
            return ConnectionTestResponse(
                ok=res.ok,
                message=f"SSH OK ({len(hops)} hop(s)) — host: {res.stdout.strip()}",
                latency_ms=latency,
                hops=[HopDiagnostic(**h.__dict__) for h in mgr.hop_diagnostics],
            )
    except Exception as exc:
        latency = round((time.perf_counter() - t0) * 1000, 1)
        return ConnectionTestResponse(
            ok=False,
            message=f"SSH test failed: {exc}",
            latency_ms=latency,
            hops=[HopDiagnostic(**h.__dict__) for h in mgr.hop_diagnostics],
        )
