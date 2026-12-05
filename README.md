# AgentRoads

**Identity, permissions, payments, memory and audit for AI agents.**

> The internet was built for people. AgentRoads is the road built for agents: a gateway that lets an
> AI agent act on a human's behalf with a verified identity, scoped permissions, bounded spending,
> human approval, and a tamper-evident audit trail, **without ever holding a vendor API key.**

![Dashboard](docs/screenshots/01-dashboard.png)

---

## Table of contents
1. [The problem](#the-problem)
2. [What AgentRoads does](#what-agentroads-does)
3. [Architecture](#architecture)
4. [Project structure](#project-structure)
5. [Quick start](#quick-start)
6. [Configuration and API keys](#configuration-and-api-keys)
7. [Running the demo](#running-the-demo)
8. [Gateway API](#gateway-api)
9. [Security model](#security-model)
10. [What is real and what is simulated](#what-is-real-and-what-is-simulated)
11. [Tests](#tests)
12. [Limitations and roadmap](#limitations-and-roadmap)

---

## The problem

Agents are becoming users of software, but almost nothing is built for them:

| Today | Risk |
|---|---|
| Agent is given a raw API key | One leak or hijack gives unlimited access |
| No proof of who the agent acts for | Vendors and users cannot trust requests |
| No spending limits or approvals | A confused or hijacked agent can burn money |
| Memory is a free-for-all | Poisoned web content can end up in long-term memory |
| No audit trail | Nobody can prove what the agent did |

## What AgentRoads does

Every agent action goes through one **gateway**. The gateway, not the LLM, decides
`ALLOW`, `NEEDS_APPROVAL` or `DENY`.

| Capability | How it works |
|---|---|
| **Identity** | Each agent has an Ed25519 key. Every request is signed over the exact request bytes. |
| **Agent Passport** | Agent ID, the human principal it acts for, allowed scopes and daily quotas, shown in the UI. |
| **Permissions** | Allow-list of `vendor + action` pairs, with expiry and a one-click kill switch. |
| **Replay protection** | One-time nonce plus a timestamp window (±300 s). |
| **Bounded payments** | Credit wallet, auto-approve below a threshold, hard cap per call, daily budget, server-side price list. |
| **Human approval** | Expensive calls pause until the user approves or rejects (dashboard or phone link). |
| **Memory** | Cache of gateway-approved lookups so repeat queries cost 0 credits. |
| **Audit** | Hash-chained, tamper-evident log. Every paid call gets a gateway-signed receipt. |

Partner API keys (Crustdata, Olostep) live **only inside the gateway**. Agents never see them.

## Architecture

```
┌──────────────────┐   signed request    ┌────────────────────────────────────────┐
│  LLM agent       │ ──────────────────► │              GATEWAY (FastAPI)         │
│  (Groq, gpt-oss) │                     │                                        │
│  holds Ed25519   │ ◄────────────────── │ 1 verify signature                     │
│  key only        │   decision/result   │ 2 replay check (nonce + timestamp)     │
└──────────────────┘                     │ 3 price list + policy engine           │
        ▲                                │ 4 approval gate (if above threshold)   │
        │                                │ 5 call vendor with gateway-held key    │
┌───────┴──────────┐   approve / reject  │ 6 debit wallet, sign receipt           │
│  Dashboard       │ ──────────────────► │ 7 append hash-chained audit row        │
│  (Streamlit)     │ ◄────────────────── └───────────┬───────────────┬────────────┘
│  Run a task      │      state, audit               │               │
│  Admin & audit   │                                 ▼               ▼
└──────────────────┘                      ┌────────────────┐  ┌──────────────────┐
                                          │ Database       │  │ Vendors          │
                                          │ SQLite or      │  │ Crustdata        │
                                          │ Supabase PG    │  │ Olostep          │
                                          └────────────────┘  └──────────────────┘
```

**Request lifecycle**

1. The agent builds a JSON request and signs the exact bytes with its private key.
2. The gateway verifies the signature, timestamp and nonce.
3. The price list and policy engine check scope, expiry, per-call cap, daily budget and approval threshold.
4. `ALLOW`: the gateway calls the vendor, debits the wallet, signs a receipt and writes the audit row.
5. `NEEDS_APPROVAL`: the request is parked (HTTP 202) until a human approves or rejects.
6. `DENY`: the reason is logged and returned. The audit chain records every outcome.

## Project structure

```
AgentRoads/
├── backend/                 # The gateway
│   ├── main.py              # FastAPI app: routes, pricing, approval flow
│   ├── policy_engine.py     # ALLOW / NEEDS_APPROVAL / DENY rules
│   ├── crypto.py            # Ed25519 signing, gateway receipts
│   ├── chain.py             # Hash-chained audit log (pure functions)
│   ├── database.py          # SQLAlchemy models (SQLite or Postgres)
│   ├── upstreams.py         # Crustdata and Olostep clients (API keys live here)
│   └── notify.py            # Optional approval webhook (Bitsbee Ops)
├── frontend/
│   └── dashboard.py         # Streamlit UI: "Run a task" and "Admin & audit" tabs
├── agent_client/
│   ├── llm_agent.py         # LLM agent (Groq) + memory cache + security test
│   ├── demo_agent.py        # Scripted end-to-end demo (no LLM)
│   └── attack_demo.py       # 7 attacks against the gateway, all must be blocked
├── sdk/
│   └── agentroads_sdk.py    # Python SDK: key generation, signing, calls
├── supabase/schema.sql      # Postgres schema
├── n8n/README.md            # Using AgentRoads from n8n
├── tests/                   # pytest suite
├── .env.example             # Copy to .env
└── requirements.txt
```

## Quick start

**Requirements:** Python 3.10+

```powershell
# Windows PowerShell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env        # then edit .env
```

```bash
# macOS / Linux
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # then edit .env
```

Start two terminals (virtual environment active in both):

```bash
# Terminal 1: gateway
uvicorn backend.main:app --reload --port 8000

# Terminal 2: dashboard
streamlit run frontend/dashboard.py
```

Open **http://localhost:8501**.

## Configuration and API keys

All secrets go in `.env`. **Never commit `.env`**; it is already in `.gitignore`.

| Variable | Required | Purpose |
|---|---|---|
| `ADMIN_TOKEN` | **Yes** | Long random string. Protects admin routes and signs approval links. |
| `GROQ_API_KEY` | For the LLM agent | Get one at [console.groq.com](https://console.groq.com). |
| `GROQ_MODEL` | No | Default `openai/gpt-oss-120b`. |
| `CRUSTDATA_API_KEY` | No | Live company data. Without it the gateway returns sandbox data. |
| `OLOSTEP_API_KEY` | No | Live web page reading. Without it the gateway returns sandbox data. |
| `DATABASE_URL` | No | Default is local SQLite. For Supabase, paste the **Session pooler** URI. |
| `GATEWAY_PRIVATE_KEY` | Recommended | 64-hex Ed25519 key so receipts stay verifiable after restarts. |
| `PUBLIC_BASE_URL` | No | Base URL used in phone approval links. Default `http://127.0.0.1:8000`. |
| `BITSBEE_WEBHOOK_URL` | No | Webhook that receives "approval needed" messages. |
| `AGENTROADS_URL` | No | Gateway URL used by clients. Default `http://127.0.0.1:8000`. |

Generate secrets:

```bash
# ADMIN_TOKEN
python -c "import secrets; print(secrets.token_urlsafe(32))"

# GATEWAY_PRIVATE_KEY
python -c "from backend.crypto import generate_agent_keypair as g; print(g()[0])"
```

**Where keys live:** Crustdata and Olostep keys are read only by `backend/upstreams.py`. The agent
process holds nothing but its own signing key (stored in `.agentroads/`, git-ignored).

**Supabase (optional):** run `supabase/schema.sql` in the SQL editor, then set `DATABASE_URL`.

## Running the demo

**In the dashboard** (tab *Run a task*), use the preset buttons:

| Preset | What it shows |
|---|---|
| Research retool.com | Normal run: memory cache, a small paid call, audit receipt |
| Deep lookup (asks approval) | A 150-credit call pauses for **Approve / Reject** |
| Security test: poisoned page | Simulated prompt injection, then blocked hijack attempts |

The *Admin & audit* tab shows permissions, wallet, kill switch and the hash-chained log.

![Approval](docs/screenshots/02-approval.png)
![Result](docs/screenshots/03-result.png)
![Security test](docs/screenshots/04-security-test.png)

**From the command line:**

```bash
python -m agent_client.llm_agent                 # LLM researches a company
python -m agent_client.llm_agent --deep          # triggers human approval
python -m agent_client.llm_agent --poison        # simulated prompt injection
python -m agent_client.demo_agent --auto-approve # scripted demo, no LLM
python -m agent_client.attack_demo               # 7 attacks, all must be blocked
```

## Gateway API

Interactive docs at **http://127.0.0.1:8000/docs** while the gateway runs.

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /v1/agents/register` | none | Register an agent's **public** key |
| `POST /v1/execute` | Ed25519 signature | Signed action request |
| `GET /v1/status/{log_id}` | `X-Agent-ID` | Poll a pending approval |
| `GET /v1/approvals/{log_id}/{approve\|reject}?sig=` | HMAC link | One-tap phone approval |
| `POST /v1/permissions` | admin token | Grant scoped permission |
| `POST /v1/wallet/topup` | admin token | Add credits |
| `POST /v1/approve/{log_id}` | admin token | Approve or reject from the dashboard |
| `POST /v1/agents/{id}/revoke`, `/reinstate` | admin token | Kill switch |
| `GET /v1/state` | admin token | Dashboard state |
| `GET /v1/audit/verify` | none | Verify the hash chain |
| `GET /v1/gateway-key` | none | Gateway public key for receipt verification |
| `GET /.well-known/agent-manifest` | none | Machine-readable discovery for agents |

Signed request headers: `X-Agent-ID` and `X-Signature` (hex Ed25519 signature of the exact body bytes).
Admin routes use `X-Admin-Token`.

## Security model

| Threat | Defence |
|---|---|
| Forged or tampered request | Ed25519 signature over exact bytes |
| Captured request replayed | Single-use nonce and timestamp window |
| Agent calls an unapproved vendor | Allow-list per agent (`vendor + action`) |
| Agent overspends | Per-call cap, daily budget, wallet balance |
| Agent under-reports cost | Gateway applies its own price list (agents can only bid up) |
| Expensive action without consent | Human approval above threshold |
| Agent misbehaves | Kill switch denies the very next request |
| Vendor key leaks via agent | Keys exist only in the gateway |
| Log edited after the fact | Hash chain: edits, deletions and reordering are detected |

## What is real and what is simulated

Being upfront about this:

| Real | Simulated for the demo |
|---|---|
| Signature, replay, policy, approval and budget enforcement | The **poisoned web page** text is injected by the test, not found on the web |
| Live Crustdata and Olostep calls (with keys) | The **Memory Guard** message in the security test is a demo label, not a content classifier |
| Hash-chained audit log and signed receipts | If the model resists the injection, the **compromised-agent calls** (`evilcorp`, 5,000-credit export) are scripted to prove the gateway blocks them |
| Memory cache of approved results | Payments are **virtual credits**, not real money |

The key claim is that **safety does not depend on the model behaving**: even a fully hijacked agent
is stopped by the gateway.

## Tests

```bash
pytest
```

30 tests covering the policy engine, signing, the audit chain and the API.

## Limitations and roadmap

- Single gateway instance (the audit chain uses an in-process lock).
- The audit chain is **tamper-evident, not tamper-proof**: someone with full database write access could recompute it. Planned: periodic checkpoints signed by the gateway key and anchored externally.
- Approval links use `GET`; a confirmation page would protect against link-preview bots.
- Prices are per vendor; next step is per-action pricing derived from request parameters.
- Next: real payment rails, multi-agent delegation, key rotation and passport revocation lists.

## License

MIT (add a `LICENSE` file before publishing).