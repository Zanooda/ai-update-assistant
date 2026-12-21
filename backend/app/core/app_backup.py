"""Portable, passphrase-encrypted full application configuration Backup & Restore.

Exports and restores:
- Credentials Vault (re-encrypted under a user-chosen backup passphrase via scrypt + AES-256-GCM,
  then re-encrypted under the destination instance's VAULT_MASTER_KEY on restore)
- Targets (including SSH jumphost links, hypervisor links, health probes, and auto-remediation policies)
- Global App Settings (AI provider + key, Telegram bot + token, Mattermost webhook/bot, Scanner config, Scheduler, Default autonomy)
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.vault import CredentialVault
from app.models.models import (
    AppSetting,
    BackupRecord,
    Credential,
    ScanRun,
    SoftwareItem,
    Target,
    UpgradeEvent,
    UpgradeJob,
    VulnerabilityFinding,
)

BACKUP_FORMAT = "update-assistant-backup"
BACKUP_VERSION = 1
_BACKUP_AAD = b"update-assistant-backup:v1"
_PORTABLE_SETTING_KEYS = (
    "ai_config",
    "telegram_config",
    "mattermost_config",
    "scanner_config",
    "schedule_config",
    "default_autonomy_mode",
)
_ACTIVE_JOB_STATUSES = (
    "queued",
    "planning",
    "awaiting_plan_approval",
    "backing_up",
    "upgrading",
    "awaiting_approval",
    "troubleshooting",
    "verifying",
    "rolling_back",
)


def _derive_backup_key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )


def _encrypt_envelope(payload: dict[str, Any], passphrase: str, counts: dict[str, int]) -> dict[str, Any]:
    if len(passphrase) < 8:
        raise ValueError("Backup passphrase must be at least 8 characters long.")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_backup_key(passphrase, salt)
    plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, plaintext, _BACKUP_AAD)
    return {
        "format": BACKUP_FORMAT,
        "version": BACKUP_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "kdf": "scrypt",
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        "counts": counts,
    }


def _decrypt_envelope(envelope: dict[str, Any], passphrase: str) -> dict[str, Any]:
    if not isinstance(envelope, dict) or envelope.get("format") != BACKUP_FORMAT:
        raise ValueError("Invalid backup file format (expected update-assistant-backup).")
    if int(envelope.get("version") or 0) != BACKUP_VERSION:
        raise ValueError(f"Unsupported backup version: {envelope.get('version')}")
    try:
        salt = base64.b64decode(str(envelope["salt_b64"]))
        nonce = base64.b64decode(str(envelope["nonce_b64"]))
        ct = base64.b64decode(str(envelope["ciphertext_b64"]))
    except Exception as exc:
        raise ValueError("Backup file is missing required encryption fields or is corrupted.") from exc

    key = _derive_backup_key(passphrase, salt)
    try:
        pt = AESGCM(key).decrypt(nonce, ct, _BACKUP_AAD)
    except InvalidTag as exc:
        raise ValueError("Invalid backup passphrase or corrupted backup file.") from exc
    try:
        data = json.loads(pt.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Decrypted backup payload is not valid JSON.") from exc
    if not isinstance(data, dict):
        raise ValueError("Decrypted backup payload has unexpected structure.")
    return data


async def export_encrypted_backup(
    db: AsyncSession,
    vault: CredentialVault,
    *,
    passphrase: str,
) -> dict[str, Any]:
    """Export all credentials, targets, and portable settings into a passphrase-encrypted envelope."""
    creds = list((await db.execute(select(Credential).order_by(Credential.created_at.asc()))).scalars().all())
    exported_creds: list[dict[str, Any]] = []
    for c in creds:
        try:
            secret_payload = vault.decrypt_dict(c.encrypted_payload, associated_data=f"credential:{c.id}")
        except Exception as exc:
            raise ValueError(f"Failed to decrypt credential '{c.name}': {exc}") from exc
        exported_creds.append(
            {
                "id": c.id,
                "name": c.name,
                "kind": c.kind,
                "description": c.description,
                "metadata_json": c.metadata_json or {},
                "jumphost_credential_id": c.jumphost_credential_id,
                "secret_payload": secret_payload,
            }
        )

    targets = list((await db.execute(select(Target).order_by(Target.created_at.asc()))).scalars().all())
    exported_targets: list[dict[str, Any]] = [
        {
            "id": t.id,
            "name": t.name,
            "target_type": t.target_type,
            "description": t.description,
            "credential_id": t.credential_id,
            "jumphost_credential_id": t.jumphost_credential_id,
            "connection_config_json": t.connection_config_json or {},
            "hypervisor_credential_id": t.hypervisor_credential_id,
            "hypervisor_config_json": t.hypervisor_config_json or {},
            "autonomy_mode": t.autonomy_mode,
            "allow_auto_reboot": bool(t.allow_auto_reboot),
            "auto_remediate_policy_json": t.auto_remediate_policy_json or {},
            "tags_json": t.tags_json or [],
            "health_probes_json": t.health_probes_json or [],
        }
        for t in targets
    ]

    setting_rows = list(
        (await db.execute(select(AppSetting).where(AppSetting.key.in_(_PORTABLE_SETTING_KEYS)))).scalars().all()
    )
    exported_settings: dict[str, Any] = {}
    for row in setting_rows:
        val = dict(row.value_json) if isinstance(row.value_json, dict) else row.value_json
        if row.key == "ai_config" and isinstance(val, dict):
            enc = val.pop("encrypted_api_key", None)
            if enc:
                try:
                    dec = vault.decrypt_dict(enc, associated_data="app_setting:ai_config")
                    val["api_key"] = dec.get("api_key", "")
                except Exception:
                    val["api_key"] = ""
        elif row.key == "telegram_config" and isinstance(val, dict):
            enc = val.pop("encrypted_bot_token", None)
            if enc:
                try:
                    dec = vault.decrypt_dict(enc, associated_data="app_setting:telegram_config")
                    val["bot_token"] = dec.get("bot_token", "")
                except Exception:
                    val["bot_token"] = ""
        elif row.key == "mattermost_config" and isinstance(val, dict):
            enc_hook = val.pop("encrypted_webhook_url", None)
            if enc_hook:
                try:
                    dec = vault.decrypt_dict(enc_hook, associated_data="app_setting:mattermost_config")
                    val["webhook_url"] = dec.get("webhook_url", "")
                except Exception:
                    val["webhook_url"] = ""
            enc_tok = val.pop("encrypted_bot_token", None)
            if enc_tok:
                try:
                    dec = vault.decrypt_dict(enc_tok, associated_data="app_setting:mattermost_config")
                    val["bot_token"] = dec.get("bot_token", "")
                except Exception:
                    val["bot_token"] = ""
        exported_settings[row.key] = val

    payload = {
        "credentials": exported_creds,
        "targets": exported_targets,
        "settings": exported_settings,
    }
    counts = {
        "credentials": len(exported_creds),
        "targets": len(exported_targets),
        "settings": len(exported_settings),
    }
    return _encrypt_envelope(payload, passphrase, counts)


async def restore_encrypted_backup(
    db: AsyncSession,
    vault: CredentialVault,
    *,
    envelope: dict[str, Any],
    passphrase: str,
    mode: str = "merge",
) -> dict[str, Any]:
    """Decrypt and restore credentials, targets, and app settings into the database."""
    if mode not in ("merge", "replace"):
        raise ValueError("Restore mode must be 'merge' or 'replace'.")

    # 1. Decrypt & validate completely BEFORE modifying any DB state
    data = _decrypt_envelope(envelope, passphrase)
    creds_in = list(data.get("credentials") or [])
    targets_in = list(data.get("targets") or [])
    settings_in = dict(data.get("settings") or {})

    if mode == "replace":
        active_job = (
            await db.execute(
                select(UpgradeJob.id).where(UpgradeJob.status.in_(_ACTIVE_JOB_STATUSES)).limit(1)
            )
        ).scalar_one_or_none()
        if active_job:
            raise ValueError(
                f"Cannot perform 'replace' restore while upgrade job {active_job[:8]} is actively running. "
                "Wait for it to finish or use 'merge' mode."
            )
        await db.execute(delete(UpgradeEvent))
        await db.execute(delete(BackupRecord))
        await db.execute(delete(UpgradeJob))
        await db.execute(delete(VulnerabilityFinding))
        await db.execute(delete(ScanRun))
        await db.execute(delete(SoftwareItem))
        await db.execute(delete(Target))
        await db.execute(delete(Credential))
        await db.flush()

    # 2. Restore credentials (pass 1 without jumphost FK, pass 2 wires jumphost FK safely)
    existing_creds = list((await db.execute(select(Credential))).scalars().all())
    by_id = {c.id: c for c in existing_creds}
    by_name = {c.name: c for c in existing_creds}
    cred_id_map: dict[str, str] = {}
    restored_creds = 0

    for item in creds_in:
        orig_id = str(item["id"])
        name = str(item["name"])
        existing = by_id.get(orig_id) or by_name.get(name)
        target_id = existing.id if existing else orig_id
        secret_payload = dict(item.get("secret_payload") or {})
        encrypted = vault.encrypt_dict(secret_payload, associated_data=f"credential:{target_id}")

        if existing:
            existing.name = name
            existing.kind = str(item["kind"])
            existing.description = str(item.get("description") or "")
            existing.metadata_json = dict(item.get("metadata_json") or {})
            existing.encrypted_payload = encrypted
            cred_id_map[orig_id] = existing.id
        else:
            row = Credential(
                id=target_id,
                name=name,
                kind=str(item["kind"]),
                description=str(item.get("description") or ""),
                metadata_json=dict(item.get("metadata_json") or {}),
                encrypted_payload=encrypted,
                jumphost_credential_id=None,
            )
            db.add(row)
            by_id[target_id] = row
            by_name[name] = row
            cred_id_map[orig_id] = target_id
        restored_creds += 1

    await db.flush()

    # Pass 2: restore jumphost_credential_id links now that all credential IDs exist
    for item in creds_in:
        orig_id = str(item["id"])
        orig_jump = item.get("jumphost_credential_id")
        mapped_id = cred_id_map.get(orig_id)
        if mapped_id and mapped_id in by_id:
            if orig_jump:
                resolved_jump = cred_id_map.get(str(orig_jump)) or (str(orig_jump) if str(orig_jump) in by_id else None)
                by_id[mapped_id].jumphost_credential_id = resolved_jump
            else:
                by_id[mapped_id].jumphost_credential_id = None

    await db.flush()

    # 3. Restore targets
    existing_targets = list((await db.execute(select(Target))).scalars().all())
    t_by_id = {t.id: t for t in existing_targets}
    t_by_name = {t.name: t for t in existing_targets}
    restored_targets = 0

    def _map_cred(cid: str | None) -> str | None:
        if not cid:
            return None
        mapped = cred_id_map.get(str(cid))
        if mapped:
            return mapped
        return str(cid) if str(cid) in by_id else None

    for item in targets_in:
        orig_tid = str(item["id"])
        name = str(item["name"])
        existing = t_by_id.get(orig_tid) or t_by_name.get(name)
        if existing:
            existing.name = name
            existing.target_type = str(item["target_type"])
            existing.description = str(item.get("description") or "")
            existing.credential_id = _map_cred(item.get("credential_id"))
            existing.jumphost_credential_id = _map_cred(item.get("jumphost_credential_id"))
            existing.connection_config_json = dict(item.get("connection_config_json") or {})
            existing.hypervisor_credential_id = _map_cred(item.get("hypervisor_credential_id"))
            existing.hypervisor_config_json = dict(item.get("hypervisor_config_json") or {})
            existing.autonomy_mode = str(item.get("autonomy_mode") or "plan_approval")
            existing.allow_auto_reboot = bool(item.get("allow_auto_reboot", False))
            existing.auto_remediate_policy_json = dict(item.get("auto_remediate_policy_json") or {})
            existing.tags_json = list(item.get("tags_json") or [])
            existing.health_probes_json = list(item.get("health_probes_json") or [])
        else:
            row = Target(
                id=orig_tid,
                name=name,
                target_type=str(item["target_type"]),
                description=str(item.get("description") or ""),
                credential_id=_map_cred(item.get("credential_id")),
                jumphost_credential_id=_map_cred(item.get("jumphost_credential_id")),
                connection_config_json=dict(item.get("connection_config_json") or {}),
                hypervisor_credential_id=_map_cred(item.get("hypervisor_credential_id")),
                hypervisor_config_json=dict(item.get("hypervisor_config_json") or {}),
                autonomy_mode=str(item.get("autonomy_mode") or "plan_approval"),
                allow_auto_reboot=bool(item.get("allow_auto_reboot", False)),
                auto_remediate_policy_json=dict(item.get("auto_remediate_policy_json") or {}),
                tags_json=list(item.get("tags_json") or []),
                health_probes_json=list(item.get("health_probes_json") or []),
            )
            db.add(row)
            t_by_id[orig_tid] = row
            t_by_name[name] = row
        restored_targets += 1

    # 4. Restore portable app settings (re-encrypting AI API key and notification secrets)
    restored_settings = 0
    for key, raw_val in settings_in.items():
        if key not in _PORTABLE_SETTING_KEYS:
            continue
        val = dict(raw_val) if isinstance(raw_val, dict) else raw_val
        if key == "ai_config" and isinstance(val, dict):
            plain_key = str(val.pop("api_key", "") or "").strip()
            val["credential_id"] = _map_cred(val.get("credential_id"))
            val["encrypted_api_key"] = (
                vault.encrypt_dict({"api_key": plain_key}, associated_data="app_setting:ai_config")
                if plain_key
                else None
            )
        elif key == "telegram_config" and isinstance(val, dict):
            plain_tok = str(val.pop("bot_token", "") or "").strip()
            val["encrypted_bot_token"] = (
                vault.encrypt_dict({"bot_token": plain_tok}, associated_data="app_setting:telegram_config")
                if plain_tok
                else None
            )
        elif key == "mattermost_config" and isinstance(val, dict):
            plain_hook = str(val.pop("webhook_url", "") or "").strip()
            plain_tok = str(val.pop("bot_token", "") or "").strip()
            val["encrypted_webhook_url"] = (
                vault.encrypt_dict({"webhook_url": plain_hook}, associated_data="app_setting:mattermost_config")
                if plain_hook
                else None
            )
            val["encrypted_bot_token"] = (
                vault.encrypt_dict({"bot_token": plain_tok}, associated_data="app_setting:mattermost_config")
                if plain_tok
                else None
            )

        existing_s = (await db.execute(select(AppSetting).where(AppSetting.key == key))).scalar_one_or_none()
        if existing_s:
            existing_s.value_json = val
        else:
            db.add(AppSetting(key=key, value_json=val))
        restored_settings += 1

    await db.commit()
    return {
        "ok": True,
        "mode": mode,
        "restored": {
            "credentials": restored_creds,
            "targets": restored_targets,
            "settings": restored_settings,
        },
        "message": (
            f"Restored {restored_creds} credential(s), {restored_targets} target(s), "
            f"and {restored_settings} setting group(s) ({mode} mode)."
        ),
    }
