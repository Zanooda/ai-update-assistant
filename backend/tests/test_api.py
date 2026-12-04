"""End-to-end FastAPI REST API tests (Auth, Vault Credentials + Jumphost Chains, Targets, Dashboard)."""

import httpx
import pytest

from app.api.deps import get_vault
from app.core.config import get_settings
from app.core.database import get_db
from app.main import create_app


@pytest.mark.asyncio
async def test_full_rest_api_flow(db_session_factory, test_settings, test_vault):
    app = create_app()

    async def _override_db():
        async with db_session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_vault] = lambda: test_vault

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Auth status needs setup initially
        r = await client.get("/api/auth/status")
        assert r.status_code == 200
        assert r.json()["needs_setup"] is True

        # 2. Setup initial admin
        r = await client.post("/api/auth/setup", json={"username": "admin", "password": "strongpassword123"})
        assert r.status_code == 201
        token = r.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # 3. Create bastion SSH credential + private target SSH credential chained via bastion
        r_bastion = await client.post(
            "/api/credentials",
            headers=headers,
            json={
                "name": "eu-bastion",
                "kind": "ssh",
                "secret_payload": {"host": "bastion.corp.local", "port": 22, "username": "jump", "password": "secret"},
            },
        )
        assert r_bastion.status_code == 201
        bastion_id = r_bastion.json()["id"]
        assert "secret" not in str(r_bastion.json())

        r_priv = await client.post(
            "/api/credentials",
            headers=headers,
            json={
                "name": "private-k8s-jump",
                "kind": "ssh",
                "jumphost_credential_id": bastion_id,
                "secret_payload": {"host": "10.20.0.5", "port": 22, "username": "ops", "password": "secret2"},
            },
        )
        assert r_priv.status_code == 201
        priv_id = r_priv.json()["id"]
        assert len(r_priv.json()["jumphost_chain"]) == 1
        assert r_priv.json()["jumphost_chain"][0]["name"] == "eu-bastion"

        # 4. Circular jumphost reference rejected with 400
        r_cycle = await client.patch(
            f"/api/credentials/{bastion_id}",
            headers=headers,
            json={"jumphost_credential_id": priv_id},
        )
        assert r_cycle.status_code == 400

        # 5. Create Linux target referencing private credential (inherits jumphost chain!)
        r_target = await client.post(
            "/api/targets",
            headers=headers,
            json={
                "name": "internal-app-01",
                "target_type": "linux_ssh",
                "credential_id": priv_id,
                "autonomy_mode": "semi_autonomous",
                "tags": ["production", "eu"],
            },
        )
        assert r_target.status_code == 201
        assert r_target.json()["jumphost_chain"][0]["name"] == "eu-bastion"

        # 6. Update OpenAI-compatible AI settings & fetch dashboard
        r_set = await client.put(
            "/api/settings",
            headers=headers,
            json={
                "ai": {
                    "base_url": "http://ollama.local:11434/v1",
                    "api_key": "sk-local-1234567890",
                    "model": "qwen2.5-coder:32b",
                },
                "default_autonomy_mode": "semi_autonomous",
            },
        )
        assert r_set.status_code == 200
        assert r_set.json()["ai"]["base_url"] == "http://ollama.local:11434/v1"
        assert r_set.json()["ai"]["api_key_masked"].endswith("7890")
        assert "sk-local" not in str(r_set.json())

        r_dash = await client.get("/api/dashboard", headers=headers)
        assert r_dash.status_code == 200
        assert r_dash.json()["targets_total"] == 1

        # 7. Change password flow
        r_bad_pw = await client.post(
            "/api/auth/change-password",
            headers=headers,
            json={"current_password": "wrongpassword", "new_password": "newstrongpassword456"},
        )
        assert r_bad_pw.status_code == 400

        r_same_pw = await client.post(
            "/api/auth/change-password",
            headers=headers,
            json={"current_password": "strongpassword123", "new_password": "strongpassword123"},
        )
        assert r_same_pw.status_code == 400

        r_chg = await client.post(
            "/api/auth/change-password",
            headers=headers,
            json={"current_password": "strongpassword123", "new_password": "newstrongpassword456"},
        )
        assert r_chg.status_code == 200
        assert r_chg.json()["ok"] is True

        # Old password must fail login; new password must succeed
        r_old_login = await client.post(
            "/api/auth/login", json={"username": "admin", "password": "strongpassword123"}
        )
        assert r_old_login.status_code == 401
        r_new_login = await client.post(
            "/api/auth/login", json={"username": "admin", "password": "newstrongpassword456"}
        )
        assert r_new_login.status_code == 200
