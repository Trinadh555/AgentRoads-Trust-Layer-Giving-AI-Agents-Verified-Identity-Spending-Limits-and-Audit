"""End-to-end demo: python -m agent_client.demo_agent [--auto-approve]

Plays both roles: the human (admin grants permissions) and the agent (signed calls).
Run the gateway first:  uvicorn backend.main:app --reload --port 8000
"""
import os
import sys
import time

import requests
from dotenv import load_dotenv

from sdk.agentroads_sdk import AgentRoads

load_dotenv()
API_URL = os.getenv("AGENTROADS_URL", "http://127.0.0.1:8000")
ADMIN = {"X-Admin-Token": os.getenv("ADMIN_TOKEN", "change-me-admin-token")}
AGENT_ID = "research_agent_01"
USER_ID = "user_ravi"


def admin_post(path, **json_body):
    r = requests.post(f"{API_URL}{path}", json=json_body, headers=ADMIN, timeout=15)
    r.raise_for_status()
    return r.json()


def show(title, res):
    print(f"--- {title}")
    print(f"    HTTP {res['http_status']} -> {str(res['body'])[:300]}\n")


def main():
    auto = "--auto-approve" in sys.argv
    print("1. Agent generates its own keypair and registers its PUBLIC key...")
    ar = AgentRoads.load_or_create(API_URL, AGENT_ID, "Research Agent")
    print("   done\n")

    print("2. Human grants scoped permissions (max 200, auto-approve <= 100, daily budget 500)...")
    for merchant, action in (("crustdata", "api_call"), ("olostep", "scrape")):
        admin_post("/v1/permissions", user_id=USER_ID, agent_id=AGENT_ID, allowed_action=action,
                   allowed_merchant=merchant, max_spend_limit=200.0, approval_threshold=100.0,
                   daily_budget=500.0, ttl_minutes=60)
    admin_post("/v1/agents/%s/reinstate" % AGENT_ID)
    print("   done\n")
    time.sleep(1)

    show("SCENARIO 1: small Crustdata lookup (30 credits) -> ALLOW",
         ar.call("crustdata", "api_call", 30, {"domain": "retool.com"}, "Research Retool"))
    show("SCENARIO 2: Olostep scrape (20 credits) -> ALLOW",
         ar.call("olostep", "scrape", 20, {"url": "https://example.com"}, "Read a web page"))

    print("--- SCENARIO 3: expensive call (150 credits) -> NEEDS_APPROVAL")
    res = ar.call("crustdata", "api_call", 150, {"domain": "stripe.com"}, "Deep enrichment")
    print(f"    HTTP {res['http_status']} -> {res['body']}")
    log_id = res["body"].get("log_id")
    if res["http_status"] == 202:
        if auto:
            print("    (auto-approving as the human for this demo run)")
            time.sleep(2)
            requests.post(f"{API_URL}/v1/approve/{log_id}?approve=true", headers=ADMIN, timeout=60)
        else:
            print("    Approve it in the dashboard (or via the phone link) ... waiting")
        final = ar.wait_for_approval(log_id)
        print(f"    Final status: {final['status']}\n")

    show("SCENARIO 4: over the hard limit (500 credits) -> DENY",
         ar.call("crustdata", "api_call", 500, {"domain": "retool.com"}, "Too expensive"))
    print("Done. Open the dashboard to see the hash-chained audit log.")


if __name__ == "__main__":
    main()
