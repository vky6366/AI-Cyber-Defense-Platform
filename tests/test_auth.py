from __future__ import annotations

from app.db import SessionLocal
from app.models import Organization


def test_signup_login_me(client, signup):
    data = signup()
    assert data["user"]["role"] == "owner"
    assert data["org"]["plan"] == "pilot"
    assert data["api_key"].startswith("kvch_live_")
    assert data["org"]["monthly_incident_limit"] > 0

    me = client.get("/api/v1/auth/me", headers=data["headers"])
    assert me.status_code == 200
    body = me.json()
    assert body["user"]["email"] == data["email"]
    assert body["org"]["id"] == data["org"]["id"]

    login = client.post("/api/v1/auth/login", json={"email": data["email"], "password": data["password"]})
    assert login.status_code == 200
    assert login.json()["token"]


def test_wrong_password_rejected(client, signup):
    data = signup()
    res = client.post("/api/v1/auth/login", json={"email": data["email"], "password": "WrongPassword1"})
    assert res.status_code == 401
    assert "Invalid email or password" in res.json()["detail"]


def test_duplicate_email_rejected(client, signup):
    data = signup()
    res = client.post(
        "/api/v1/auth/signup",
        json={"org_name": "Other", "name": "X", "email": data["email"], "password": "StrongPass123"},
    )
    assert res.status_code == 409


def test_weak_password_rejected(client):
    res = client.post(
        "/api/v1/auth/signup",
        json={"org_name": "Other", "name": "X", "email": "weak@acme.test", "password": "short"},
    )
    assert res.status_code == 422


def test_unauthenticated_requests_rejected(client):
    assert client.get("/api/v1/incidents").status_code == 401
    assert client.get("/api/v1/incidents").status_code == 401
    assert client.post("/api/v1/ingest/json", json={"logs": [{"event": "login_failed"}]}).status_code == 401
    assert client.get("/api/v1/incidents", headers={"Authorization": "Bearer not-a-token"}).status_code == 401
    assert client.get("/api/v1/incidents", headers={"X-API-Key": "kvch_live_invalid"}).status_code == 401


def test_api_key_auth_and_revocation(client, signup):
    data = signup()
    api_key = data["api_key"]
    headers = {"X-API-Key": api_key}

    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["principal"]["actor_type"] == "api_key"

    keys = client.get("/api/v1/api-keys", headers=data["headers"]).json()
    assert len(keys) == 1
    key_id = keys[0]["id"]

    created = client.post("/api/v1/api-keys", json={"name": "Wazuh forwarder"}, headers=data["headers"])
    assert created.status_code == 201
    assert created.json()["api_key"].startswith("kvch_live_")

    revoked = client.delete(f"/api/v1/api-keys/{key_id}", headers=data["headers"])
    assert revoked.status_code == 200
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_roles_and_seat_limits(client, signup):
    owner = signup()
    headers = owner["headers"]

    created = client.post("/api/v1/team", json={"name": "Viewer", "email": "viewer@acme.test", "role": "viewer"}, headers=headers)
    assert created.status_code == 201
    temp_password = created.json()["temporary_password"]

    viewer_login = client.post("/api/v1/auth/login", json={"email": "viewer@acme.test", "password": temp_password})
    assert viewer_login.status_code == 200
    viewer_headers = {"Authorization": f"Bearer {viewer_login.json()['token']}"}

    # Viewer can read incidents and keys, but cannot approve or read audit logs.
    assert client.get("/api/v1/incidents", headers=viewer_headers).status_code == 200
    assert client.get("/api/v1/audit-logs", headers=viewer_headers).status_code == 403
    assert client.post("/api/v1/api-keys", json={"name": "nope"}, headers=viewer_headers).status_code == 403
    assert client.post("/api/v1/team", json={"email": "x@acme.test"}, headers=viewer_headers).status_code == 403

    # Pilot plan has 3 seats: owner + viewer + analyst = 3, fourth must fail.
    assert client.post("/api/v1/team", json={"name": "Analyst", "email": "analyst@acme.test", "role": "analyst"}, headers=headers).status_code == 201
    fourth = client.post("/api/v1/team", json={"name": "Fourth", "email": "fourth@acme.test", "role": "analyst"}, headers=headers)
    assert fourth.status_code == 402


def test_audit_log_records_signup_and_login(client, signup):
    data = signup()
    client.post("/api/v1/auth/login", json={"email": data["email"], "password": data["password"]})
    logs = client.get("/api/v1/audit-logs", headers=data["headers"]).json()["items"]
    actions = [row["action"] for row in logs]
    assert "auth.signup" in actions
    assert "auth.login" in actions
