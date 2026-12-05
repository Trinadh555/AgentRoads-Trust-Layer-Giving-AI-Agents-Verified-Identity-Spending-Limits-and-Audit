"""End-to-end gateway tests (SQLite, sandbox upstreams). Requires: pip install -r requirements.txt"""
import json
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from backend.crypto import generate_agent_keypair, sign_bytes
from backend.database import AuditLog, SessionLocal
from backend.main import app

ADMIN = {"X-Admin-Token": "test-admin"}


@pytest.fixture(scope="module")
def client():
    return TestClient(app)


def make_agent(client, agent_id):
    priv, pub = generate_agent_keypair()
    r = client.post("/v1/agents/register", json={"agent_id": agent_id, "name": agent_id, "public_key": pub})
    assert r.status_code == 200, r.text
    return priv


def grant(client, agent_id, merchant="crustdata", action="api_call", max_spend=200.0,
          threshold=100.0, daily=None, user="user_test"):
    r = client.post("/v1/permissions", headers=ADMIN, json={
        "user_id": user, "agent_id": agent_id, "allowed_action": action,
        "allowed_merchant": merchant, "max_spend_limit": max_spend,
        "approval_threshold": threshold, "daily_budget": daily, "ttl_minutes": 30})
    assert r.status_code == 200, r.text


def signed_post(client, agent_id, priv, **over):
    payload = {"action": "api_call", "merchant": "crustdata", "amount": 10.0, "currency": "CREDITS",
               "intent_summary": "test", "params": {"domain": "retool.com"},
               "nonce": uuid.uuid4().hex, "timestamp": int(time.time())}
    payload.update(over)
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    headers = {"X-Agent-ID": agent_id, "X-Signature": sign_bytes(priv, body),
               "Content-Type": "application/json"}
    return client.post("/v1/execute", content=body, headers=headers), body, headers


def test_register_conflict(client):
    make_agent(client, "agent_dup")
    _, pub = generate_agent_keypair()
    r = client.post("/v1/agents/register", json={"agent_id": "agent_dup", "name": "x", "public_key": pub})
    assert r.status_code == 409


def test_admin_endpoints_require_token(client):
    make_agent(client, "agent_auth")
    r = client.post("/v1/permissions", json={"agent_id": "agent_auth", "allowed_action": "a",
                    "allowed_merchant": "m", "max_spend_limit": 10, "approval_threshold": 5})
    assert r.status_code == 401
    assert client.post("/v1/approve/whatever").status_code == 401
    assert client.get("/v1/state").status_code == 401


def test_allow_flow_returns_result_and_receipt(client):
    priv = make_agent(client, "agent_ok")
    grant(client, "agent_ok")
    r, _, _ = signed_post(client, "agent_ok", priv)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["decision"] == "ALLOW"
    assert body["result"]["source"] == "crustdata_sandbox_fallback"
    assert body["receipt_hash"] and body["receipt_signature"]


def test_replay_is_blocked(client):
    priv = make_agent(client, "agent_replay")
    grant(client, "agent_replay")
    r1, body, headers = signed_post(client, "agent_replay", priv)
    assert r1.status_code == 200
    r2 = client.post("/v1/execute", content=body, headers=headers)
    assert r2.status_code == 403
    assert "replay" in r2.json()["detail"]["reason"].lower()


def test_forged_and_tampered_signatures_blocked(client):
    priv = make_agent(client, "agent_forge")
    grant(client, "agent_forge")
    other_priv, _ = generate_agent_keypair()
    r, body, headers = signed_post(client, "agent_forge", other_priv)
    assert r.status_code == 401
    r, body, headers = signed_post(client, "agent_forge", priv)
    tampered = body.replace(b'"amount":10.0', b'"amount":1.0')
    assert tampered != body
    nonce_changed = tampered.replace(json.loads(body)["nonce"].encode(), uuid.uuid4().hex.encode())
    r2 = client.post("/v1/execute", content=nonce_changed, headers=headers)
    assert r2.status_code == 401


def test_stale_timestamp_blocked(client):
    priv = make_agent(client, "agent_stale")
    grant(client, "agent_stale")
    r, _, _ = signed_post(client, "agent_stale", priv, timestamp=int(time.time()) - 3600)
    assert r.status_code == 403


def test_hard_limit_and_allowlist(client):
    priv = make_agent(client, "agent_limits")
    grant(client, "agent_limits")
    r, _, _ = signed_post(client, "agent_limits", priv, amount=500.0)
    assert r.status_code == 403 and "exceeds" in r.json()["detail"]["reason"].lower()
    r, _, _ = signed_post(client, "agent_limits", priv, merchant="evilcorp")
    assert r.status_code == 403


def test_daily_budget(client):
    priv = make_agent(client, "agent_budget")
    grant(client, "agent_budget", threshold=100.0, max_spend=100.0, daily=50.0)
    assert signed_post(client, "agent_budget", priv, amount=30.0)[0].status_code == 200
    r, _, _ = signed_post(client, "agent_budget", priv, amount=30.0)
    assert r.status_code == 403 and "daily budget" in r.json()["detail"]["reason"].lower()


def test_approval_flow(client):
    priv = make_agent(client, "agent_appr")
    grant(client, "agent_appr", max_spend=200.0, threshold=100.0)
    r, _, _ = signed_post(client, "agent_appr", priv, amount=150.0)
    assert r.status_code == 202
    log_id = r.json()["log_id"]

    st = client.get(f"/v1/status/{log_id}", headers={"X-Agent-ID": "agent_appr"}).json()
    assert st["status"] == "PENDING"

    ok = client.post(f"/v1/approve/{log_id}?approve=true", headers=ADMIN)
    assert ok.status_code == 200, ok.text
    st = client.get(f"/v1/status/{log_id}", headers={"X-Agent-ID": "agent_appr"}).json()
    assert st["status"] == "APPROVED_BY_HUMAN" and st["result"]["source"] == "crustdata_sandbox_fallback"

    again = client.post(f"/v1/approve/{log_id}?approve=true", headers=ADMIN)
    assert again.status_code == 409


def test_rejection_flow(client):
    priv = make_agent(client, "agent_rej")
    grant(client, "agent_rej")
    r, _, _ = signed_post(client, "agent_rej", priv, amount=150.0)
    log_id = r.json()["log_id"]
    assert client.post(f"/v1/approve/{log_id}?approve=false", headers=ADMIN).status_code == 200
    st = client.get(f"/v1/status/{log_id}", headers={"X-Agent-ID": "agent_rej"}).json()
    assert st["status"] == "REJECTED_BY_HUMAN"


def test_approval_blocked_if_agent_revoked_meanwhile(client):
    priv = make_agent(client, "agent_late")
    grant(client, "agent_late")
    r, _, _ = signed_post(client, "agent_late", priv, amount=150.0)
    log_id = r.json()["log_id"]
    assert client.post("/v1/agents/agent_late/revoke", headers=ADMIN).status_code == 200
    assert client.post(f"/v1/approve/{log_id}?approve=true", headers=ADMIN).status_code == 403


def test_kill_switch_and_reinstate(client):
    priv = make_agent(client, "agent_kill")
    grant(client, "agent_kill")
    assert signed_post(client, "agent_kill", priv)[0].status_code == 200
    assert client.post("/v1/agents/agent_kill/revoke", headers=ADMIN).status_code == 200
    r, _, _ = signed_post(client, "agent_kill", priv)
    assert r.status_code == 403 and "revoked" in r.json()["detail"]["reason"].lower()
    client.post("/v1/agents/agent_kill/reinstate", headers=ADMIN)
    assert signed_post(client, "agent_kill", priv)[0].status_code == 200


def test_manifest_and_gateway_key(client):
    m = client.get("/.well-known/agent-manifest").json()
    assert m["auth"]["scheme"] == "ed25519-signed-body"
    assert client.get("/v1/gateway-key").json()["public_key"] == m["gateway_public_key"]


def test_underbid_is_repriced_by_gateway(client):
    priv = make_agent(client, "agent_underbid")
    grant(client, "agent_underbid")
    r, _, _ = signed_post(client, "agent_underbid", priv, amount=1.0)
    assert r.status_code == 200, r.text
    assert r.json()["cost"] == 30.0  # agent claimed 1, gateway price list says 30
    # With a lower approval threshold, the under-bid now correctly needs a human
    grant(client, "agent_underbid", threshold=20.0)
    r, _, _ = signed_post(client, "agent_underbid", priv, amount=1.0)
    assert r.status_code == 202, r.text


# NOTE: keep this LAST: it deliberately tampers with the database.
def test_audit_chain_intact_then_detects_tampering(client):
    assert client.get("/v1/audit/verify").json()["ok"] is True
    db = SessionLocal()
    row = db.query(AuditLog).filter(AuditLog.seq == 2).first()
    row.reason = "tampered by attacker"
    db.commit()
    db.close()
    res = client.get("/v1/audit/verify").json()
    assert res["ok"] is False and res["broken_at_seq"] == 2
