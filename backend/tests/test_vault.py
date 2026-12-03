"""Tests for AES-256-GCM encrypted credential vault."""

import pytest

from app.core.vault import CredentialVault, VaultError, build_credential_metadata, mask_secret


def test_vault_roundtrip_and_unique_nonces():
    vault = CredentialVault("super-secret-master-key-1234567890")
    payload = {"username": "ops", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc"}

    enc1 = vault.encrypt_dict(payload, associated_data="cred-1")
    enc2 = vault.encrypt_dict(payload, associated_data="cred-1")

    assert enc1 != enc2  # Fresh 96-bit nonce per encryption
    assert vault.decrypt_dict(enc1, associated_data="cred-1") == payload
    assert vault.decrypt_dict(enc2, associated_data="cred-1") == payload


def test_vault_rejects_wrong_aad_and_tampering():
    vault = CredentialVault("super-secret-master-key-1234567890")
    enc = vault.encrypt_dict({"secret": "top-secret"}, associated_data="cred-a")

    with pytest.raises(VaultError):
        vault.decrypt_dict(enc, associated_data="cred-b")

    tampered = enc[:-4] + ("AAAA" if enc[-4:] != "AAAA" else "BBBB")
    with pytest.raises(VaultError):
        vault.decrypt_dict(tampered, associated_data="cred-a")


def test_vault_wrong_master_key_fails():
    v1 = CredentialVault("master-key-one-1234567890")
    v2 = CredentialVault("master-key-two-1234567890")
    enc = v1.encrypt_dict({"token": "xyz"})
    with pytest.raises(VaultError):
        v2.decrypt_dict(enc)


def test_metadata_masking_never_exposes_raw_secrets():
    meta = build_credential_metadata(
        "hypervisor_proxmox",
        {
            "api_url": "https://pve.local:8006",
            "token_id": "root@pam!ua",
            "token_secret": "12345678-abcd-efgh-ijkl-999988887777",
        },
    )
    assert meta["token_secret_masked"].endswith("7777")
    assert "12345678" not in str(meta)
    assert mask_secret("short") == "****"
