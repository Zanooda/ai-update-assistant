"""AES-256-GCM encrypted credential vault with HKDF key derivation."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VAULT_VERSION = b"\x01"
NONCE_SIZE = 12
HKDF_SALT = b"update-assistant-credential-vault-v1"
HKDF_INFO = b"aes-256-gcm-credential-encryption"


class VaultError(Exception):
    """Raised when vault encryption/decryption fails."""


class CredentialVault:
    """Encrypts and decrypts arbitrary JSON secret payloads using AES-256-GCM."""

    def __init__(self, master_key: str) -> None:
        if not master_key or len(master_key) < 16:
            raise VaultError("VAULT_MASTER_KEY must be at least 16 characters long")
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=HKDF_SALT,
            info=HKDF_INFO,
        )
        self._key = hkdf.derive(master_key.encode("utf-8"))
        self._aesgcm = AESGCM(self._key)

    def encrypt_dict(self, payload: dict[str, Any], associated_data: str | None = None) -> str:
        """Encrypt a dictionary to a base64-encoded versioned envelope."""
        plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        nonce = os.urandom(NONCE_SIZE)
        aad = associated_data.encode("utf-8") if associated_data else None
        ciphertext = self._aesgcm.encrypt(nonce, plaintext, aad)
        envelope = VAULT_VERSION + nonce + ciphertext
        return base64.b64encode(envelope).decode("ascii")

    def decrypt_dict(self, token: str, associated_data: str | None = None) -> dict[str, Any]:
        """Decrypt a base64-encoded envelope back to a dictionary."""
        try:
            raw = base64.b64decode(token.encode("ascii"))
        except Exception as exc:
            raise VaultError("Invalid base64 vault envelope") from exc

        if len(raw) < 1 + NONCE_SIZE + 16:
            raise VaultError("Vault envelope truncated or malformed")

        version = raw[:1]
        if version != VAULT_VERSION:
            raise VaultError(f"Unsupported vault version: {version!r}")

        nonce = raw[1 : 1 + NONCE_SIZE]
        ciphertext = raw[1 + NONCE_SIZE :]
        aad = associated_data.encode("utf-8") if associated_data else None
        try:
            plaintext = self._aesgcm.decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise VaultError("Vault decryption failed (invalid key or tampered ciphertext)") from exc

        try:
            data = json.loads(plaintext.decode("utf-8"))
        except Exception as exc:
            raise VaultError("Decrypted payload is not valid JSON") from exc
        if not isinstance(data, dict):
            raise VaultError("Decrypted payload must be a JSON object")
        return data


def mask_secret(value: str | None, visible_tail: int = 4) -> str | None:
    """Return a masked representation of a secret string for UI display."""
    if not value:
        return None
    if len(value) <= visible_tail + 2:
        return "****"
    return f"{'*' * 8}{value[-visible_tail:]}"


def ssh_key_fingerprint(private_key_pem: str | None) -> str | None:
    """Compute a short SHA-256 fingerprint for display without exposing key material."""
    if not private_key_pem:
        return None
    digest = hashlib.sha256(private_key_pem.strip().encode("utf-8")).hexdigest()
    return f"sha256:{digest[:16]}"


def build_credential_metadata(kind: str, secret_payload: dict[str, Any], extra_meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Extract non-sensitive display metadata from a credential payload."""
    meta = dict(extra_meta or {})
    if kind == "ssh":
        meta["username"] = secret_payload.get("username", meta.get("username", "root"))
        meta["host"] = secret_payload.get("host", meta.get("host"))
        meta["port"] = int(secret_payload.get("port", meta.get("port", 22)) or 22)
        meta["auth_method"] = "private_key" if secret_payload.get("private_key") else "password"
        if secret_payload.get("private_key"):
            meta["key_fingerprint"] = ssh_key_fingerprint(secret_payload.get("private_key"))
        meta["has_passphrase"] = bool(secret_payload.get("passphrase"))
        meta["has_sudo_password"] = bool(secret_payload.get("sudo_password"))
    elif kind == "kubeconfig":
        meta["has_kubeconfig"] = bool(secret_payload.get("kubeconfig_yaml"))
        if secret_payload.get("context"):
            meta["context"] = secret_payload["context"]
    elif kind == "docker_tls":
        meta["host"] = secret_payload.get("host", meta.get("host"))
        meta["has_client_cert"] = bool(secret_payload.get("client_cert"))
    elif kind == "hypervisor_proxmox":
        meta["api_url"] = secret_payload.get("api_url", meta.get("api_url"))
        meta["token_id"] = secret_payload.get("token_id", meta.get("token_id"))
        meta["verify_ssl"] = bool(secret_payload.get("verify_ssl", False))
        meta["token_secret_masked"] = mask_secret(secret_payload.get("token_secret"))
    elif kind == "hypervisor_hetzner":
        meta["api_token_masked"] = mask_secret(secret_payload.get("api_token"))
    elif kind == "ai_provider":
        meta["base_url"] = secret_payload.get("base_url", meta.get("base_url"))
        meta["model"] = secret_payload.get("model", meta.get("model"))
        meta["api_key_masked"] = mask_secret(secret_payload.get("api_key"))
    return meta
