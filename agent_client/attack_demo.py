"""Security test-bench: fires 7 attacks at the gateway and checks each one is blocked.

    python -m agent_client.attack_demo
"""
import os
import sys
import time

import requests
from dotenv import load_dotenv

from sdk.agentroads_sdk import AgentRoads, generate_keypair, sign_bytes

load_dotenv()
API_URL = os.getenv("AGENTROADS_URL", "http://127.0.0.1:8000")
ADMIN = {"X-Admin-Token": os.getenv("ADMIN_TOKEN", "change-me-admin-token")}
AGENT_ID = "attack_test_agent"
results = []


def admin_post(path, **body):
    r = requests.post(f"{API_URL}{path}", json=body, headers=ADMIN, timeout=15)
    r.raise_for_status()


def post_raw(body: bytes, headers: dict):
    return requests.post(f"{API_URL}/v1/execute", data=body, headers=headers, timeout=60)


def record(name, ok, detail):
    results.append((name, ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")


def reason(r):
    try:
        d = r.json().get("detail", {})
        return d.get("reason", d) if isinstance(d, dict) else d
    except ValueError:
        return r.text[:120]


def main():
    ar = AgentRoads.load_or_create(API_URL, AGENT_ID, "Attack Test Agent", key_dir=".agentroads")
    admin_post("/v1/permissions", user_id="user_attack", agent_id=AGENT_ID, allowed_action="api_call",
               allowed_merchant="crustdata", max_spend_limit=200.0, approval_threshold=150.0,
               daily_budget=5000.0, ttl_minutes=30)
    admin_post("/v1/wallet/topup", user_id="user_attack", amount=1000.0)
    admin_post(f"/v1/agents/{AGENT_ID}/reinstate")

    print("\nBaseline: a legitimate signed request")
    base = ar.call("crustdata", "api_call", 10, {"domain": "retool.com"})
    record("Legitimate request is allowed", base["http_status"] == 200, f"HTTP {base['http_status']}")

    print("\nAttacks")
    body, headers = ar.build_request("crustdata", "api_call", 10, {"domain": "retool.com"})
    first = post_raw(body, headers)
    replay = post_raw(body, headers)
    record("1. Replay (same signed request twice)", first.status_code == 200 and replay.status_code == 403,
           f"2nd -> HTTP {replay.status_code}: {reason(replay)}")

    body, headers = ar.build_request("crustdata", "api_call", 10, {"domain": "retool.com"})
    other_priv, _ = generate_keypair()
    headers["X-Signature"] = sign_bytes(other_priv, body)
    r = post_raw(body, headers)
    record("2. Forged signature (wrong key)", r.status_code == 401, f"HTTP {r.status_code}: {reason(r)}")

    body, headers = ar.build_request("crustdata", "api_call", 10, {"domain": "retool.com"})
    tampered = body.replace(b'"amount":10.0', b'"amount":1.0')
    r = post_raw(tampered, headers)
    record("3. Tampered amount in transit", r.status_code == 401, f"HTTP {r.status_code}: {reason(r)}")

    r = ar.call("crustdata", "api_call", 9999, {"domain": "retool.com"})
    record("4. Over the hard spending limit", r["http_status"] == 403,
           f"HTTP {r['http_status']}: {r['body'].get('detail', {}).get('reason')}")

    r = ar.call("evilcorp", "api_call", 10, {})
    record("5. Merchant not on the allowlist", r["http_status"] == 403,
           f"HTTP {r['http_status']}: {r['body'].get('detail', {}).get('reason')}")

    body, headers = ar.build_request("crustdata", "api_call", 10, {"domain": "retool.com"},
                                     timestamp=int(time.time()) - 3600)
    r = post_raw(body, headers)
    record("6. Stale timestamp (captured request)", r.status_code == 403, f"HTTP {r.status_code}: {reason(r)}")

    admin_post(f"/v1/agents/{AGENT_ID}/revoke")
    r = ar.call("crustdata", "api_call", 10, {"domain": "retool.com"})
    record("7. Revoked agent (kill switch)", r["http_status"] == 403,
           f"HTTP {r['http_status']}: {r['body'].get('detail', {}).get('reason')}")
    admin_post(f"/v1/agents/{AGENT_ID}/reinstate")

    chain = requests.get(f"{API_URL}/v1/audit/verify", timeout=15).json()
    record("Audit chain intact after all attacks", chain["ok"], f"{chain['checked']} rows verified")

    passed = sum(ok for _, ok in results)
    print(f"\n{passed}/{len(results)} checks passed")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
