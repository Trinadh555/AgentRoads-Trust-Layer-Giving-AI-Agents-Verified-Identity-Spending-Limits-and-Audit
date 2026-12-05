"""AgentRoads Python SDK. Self-contained: generates keys locally, signs every request.

    from sdk.agentroads_sdk import AgentRoads
    ar = AgentRoads.load_or_create("http://127.0.0.1:8000", "my_agent", "My Agent")
    r = ar.call("crustdata", "api_call", 30, params={"domain": "retool.com"})
"""
import json
import os
import time
import uuid
from pathlib import Path

import requests
from cryptography.hazmat.primitives.asymmetric import ed25519


def generate_keypair():
    key = ed25519.Ed25519PrivateKey.generate()
    return key.private_bytes_raw().hex(), key.public_key().public_bytes_raw().hex()


def sign_bytes(private_key_hex: str, data: bytes) -> str:
    key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
    return key.sign(data).hex()


class AgentRoads:
    def __init__(self, base_url: str, agent_id: str, private_key_hex: str):
        self.base_url = base_url.rstrip("/")
        self.agent_id = agent_id
        self.private_key_hex = private_key_hex

    @classmethod
    def load_or_create(cls, base_url, agent_id, name=None, key_dir=".agentroads"):
        """Loads the agent's private key from disk (or creates it) and registers the PUBLIC key."""
        path = Path(key_dir) / f"{agent_id}.key"
        path.parent.mkdir(parents=True, exist_ok=True)
        created = False
        if path.exists():
            priv = path.read_text().strip()
            pub = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv)) \
                .public_key().public_bytes_raw().hex()
        else:
            priv, pub = generate_keypair()
            path.write_text(priv)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            created = True
        r = requests.post(f"{base_url.rstrip('/')}/v1/agents/register",
                          json={"agent_id": agent_id, "name": name or agent_id, "public_key": pub},
                          timeout=15)
        if r.status_code == 409 and created:
            path.unlink()
            raise RuntimeError(f"agent_id '{agent_id}' is already registered with a different key.")
        if r.status_code not in (200, 409):
            raise RuntimeError(f"Register failed: {r.status_code} {r.text}")
        return cls(base_url, agent_id, priv)

    # -- low level: build the exact bytes + signature that go on the wire
    def build_request(self, merchant, action, amount, params=None, intent_summary="",
                      nonce=None, timestamp=None, currency="CREDITS"):
        payload = {
            "action": action, "merchant": merchant, "amount": float(amount), "currency": currency,
            "intent_summary": intent_summary, "params": params or {},
            "nonce": nonce or uuid.uuid4().hex,
            "timestamp": int(timestamp if timestamp is not None else time.time()),
        }
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers = {"X-Agent-ID": self.agent_id,
                   "X-Signature": sign_bytes(self.private_key_hex, body),
                   "Content-Type": "application/json"}
        return body, headers

    def call(self, merchant, action, amount, params=None, intent_summary="") -> dict:
        body, headers = self.build_request(merchant, action, amount, params, intent_summary)
        r = requests.post(f"{self.base_url}/v1/execute", data=body, headers=headers, timeout=90)
        return {"http_status": r.status_code, "body": r.json()}

    def status(self, log_id: str) -> dict:
        r = requests.get(f"{self.base_url}/v1/status/{log_id}",
                         headers={"X-Agent-ID": self.agent_id}, timeout=15)
        return r.json()

    def wait_for_approval(self, log_id: str, timeout=180, interval=2) -> dict:
        deadline = time.time() + timeout
        while time.time() < deadline:
            st = self.status(log_id)
            if st.get("status") != "PENDING":
                return st
            time.sleep(interval)
        return {"status": "TIMEOUT", "log_id": log_id}
