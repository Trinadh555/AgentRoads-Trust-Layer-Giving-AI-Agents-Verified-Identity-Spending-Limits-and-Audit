import hashlib
import hmac
import json
import os
import threading
import time
import uuid
from datetime import datetime, timedelta
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.database import (Agent, AuditLog, Permission, RequestNonce, SessionLocal,
                              Wallet, init_db, utcnow)
from backend.chain import GENESIS_HASH, compute_hash, verify_chain
from backend.crypto import (generate_receipt_hash, gateway_public_key, sign_receipt,
                            verify_bytes)
from backend.notify import notify_approval_needed
from backend.policy_engine import evaluate_policy
from backend.upstreams import UpstreamError, call_upstream_service

ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "change-me-admin-token")
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
MAX_CLOCK_SKEW_SECONDS = 300

if ADMIN_TOKEN == "change-me-admin-token":
    print("WARNING: ADMIN_TOKEN is the default. Set a strong ADMIN_TOKEN in .env before deploying.")

init_db()
app = FastAPI(title="AgentRoads Gateway", version="2.0.0")
_audit_lock = threading.Lock()  # single-process safe; one gateway instance for the hackathon


# ----------------------------------------------------------------- helpers
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


async def raw_body(request: Request) -> bytes:
    return await request.body()


def require_admin(x_admin_token: str = Header(default="")):
    if not hmac.compare_digest(x_admin_token.encode(), ADMIN_TOKEN.encode()):
        raise HTTPException(status_code=401, detail="Invalid or missing X-Admin-Token.")


def row_to_dict(obj) -> dict:
    out = {}
    for c in obj.__table__.columns:
        v = getattr(obj, c.name)
        out[c.name] = v.isoformat() if isinstance(v, datetime) else v
    return out


def approval_sig(log_id: str, decision: str) -> str:
    msg = f"{log_id}:{decision}".encode()
    return hmac.new(ADMIN_TOKEN.encode(), msg, hashlib.sha256).hexdigest()[:32]


def append_audit(db: Session, *, agent_id, action, merchant, amount, payload_json, signature,
                 decision, reason=None, receipt_hash=None, receipt_signature=None,
                 result_json=None, ref_log_id=None, log_id=None) -> AuditLog:
    """Writes one hash-chained row (and commits anything else pending in the session)."""
    with _audit_lock:
        last = db.query(AuditLog).order_by(AuditLog.seq.desc()).first()
        prev_hash = last.hash if last else GENESIS_HASH
        log = AuditLog(
            log_id=log_id or str(uuid.uuid4()),
            seq=(last.seq if last else 0) + 1,
            agent_id=agent_id, action=action, merchant=merchant, amount=float(amount),
            payload_json=payload_json, signature=signature, decision=decision, reason=reason,
            receipt_hash=receipt_hash, receipt_signature=receipt_signature,
            result_json=result_json, ref_log_id=ref_log_id,
            prev_hash=prev_hash, created_at=utcnow(),
        )
        log.hash = compute_hash(prev_hash, row_to_dict(log))
        db.add(log)
        db.commit()
    return log


def find_permission(db: Session, agent_id: str, action: str, merchant: str) -> Optional[Permission]:
    perms = (db.query(Permission)
             .filter(Permission.agent_id == agent_id, Permission.is_revoked == False)  # noqa: E712
             .order_by(Permission.expires_at.desc()).all())
    for p in perms:
        if p.allowed_action == action and p.allowed_merchant == merchant:
            return p
    return perms[0] if perms else None  # fallback gives a precise DENY reason from the policy


def spent_today(db: Session, agent_id: str, merchant: str) -> float:
    start = utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    rows = (db.query(AuditLog)
            .filter(AuditLog.agent_id == agent_id, AuditLog.merchant == merchant,
                    AuditLog.created_at >= start,
                    AuditLog.decision.in_(["ALLOW", "APPROVED_BY_HUMAN"])).all())
    return float(sum(r.amount for r in rows))


# ----------------------------------------------------------------- schemas
class AgentCreate(BaseModel):
    agent_id: str = Field(pattern=r"^[A-Za-z0-9_\-]{3,64}$")
    name: str = Field(min_length=1, max_length=100)
    public_key: str = Field(pattern=r"^[0-9a-fA-F]{64}$")  # agent generates keys locally


class PermissionCreate(BaseModel):
    user_id: str = "user_ravi"
    agent_id: str
    allowed_action: str
    allowed_merchant: str
    max_spend_limit: float = Field(gt=0)
    approval_threshold: float = Field(gt=0)
    daily_budget: Optional[float] = Field(default=None, gt=0)
    ttl_minutes: int = Field(default=30, gt=0, le=60 * 24 * 30)


class TopUp(BaseModel):
    user_id: str
    amount: float = Field(gt=0)


class ActionRequest(BaseModel):
    action: str = Field(min_length=1, max_length=64)
    merchant: str = Field(min_length=1, max_length=64)  # upstream name, e.g. crustdata / olostep
    amount: float = Field(gt=0, le=10_000_000)  # cost in budget credits
    currency: str = "CREDITS"
    intent_summary: str = Field(default="", max_length=500)
    params: dict = Field(default_factory=dict)
    nonce: str = Field(min_length=8, max_length=128)  # one-time value (replay protection)
    timestamp: int  # unix seconds


# Server-side price list (credits per call). The GATEWAY decides what a call costs,
# so a hijacked agent cannot under-report the cost to slip under a threshold.
UPSTREAM_PRICES = {"crustdata": 30.0, "olostep": 20.0}


def apply_pricing(payload: ActionRequest):
    """Returns (payload_with_effective_amount, claimed_amount). Agents can only bid UP, never below list price."""
    list_price = UPSTREAM_PRICES.get(payload.merchant.lower())
    if list_price is None or payload.amount >= list_price:
        return payload, payload.amount
    return payload.model_copy(update={"amount": list_price}), payload.amount


# ----------------------------------------------------------------- shared execution logic
def _deny(db, status_code, agent_id, payload, body_text, signature, reason):
    log = append_audit(db, agent_id=agent_id, action=payload.action, merchant=payload.merchant,
                       amount=payload.amount, payload_json=body_text, signature=signature,
                       decision="DENY", reason=reason)
    raise HTTPException(status_code=status_code,
                        detail={"decision": "DENY", "reason": reason, "log_id": log.log_id})


def _run_allowed(db, *, agent_id, perm, payload: ActionRequest, body_text, signature,
                 decision, reason, ref_log_id=None):
    """Balance check -> call upstream -> debit wallet -> signed receipt -> audit row."""
    wallet = db.query(Wallet).filter(Wallet.user_id == perm.user_id).first()
    if not wallet or wallet.balance < payload.amount:
        log = append_audit(db, agent_id=agent_id, action=payload.action, merchant=payload.merchant,
                           amount=payload.amount, payload_json=body_text, signature=signature,
                           decision="DENY", reason="Insufficient virtual wallet balance.",
                           ref_log_id=ref_log_id)
        raise HTTPException(status_code=403, detail={"decision": "DENY",
                            "reason": "Insufficient virtual wallet balance.", "log_id": log.log_id})
    try:
        result = call_upstream_service(payload.merchant, payload.action, payload.params)
    except UpstreamError as e:
        log = append_audit(db, agent_id=agent_id, action=payload.action, merchant=payload.merchant,
                           amount=payload.amount, payload_json=body_text, signature=signature,
                           decision="UPSTREAM_ERROR", reason=str(e)[:300], ref_log_id=ref_log_id)
        raise HTTPException(status_code=502, detail={"decision": "UPSTREAM_ERROR",
                            "reason": str(e)[:300], "log_id": log.log_id})

    wallet.balance = round(wallet.balance - payload.amount, 2)
    log_id = str(uuid.uuid4())
    receipt_hash = generate_receipt_hash(agent_id, payload.model_dump(), signature)
    receipt_signature = sign_receipt({
        "log_id": log_id, "agent_id": agent_id, "merchant": payload.merchant,
        "amount": payload.amount, "receipt_hash": receipt_hash,
    })
    result_json = json.dumps(result, default=str)
    if len(result_json) > 50_000:
        result = {"truncated": True, "preview": result_json[:2000]}
        result_json = json.dumps(result)
    log = append_audit(db, agent_id=agent_id, action=payload.action, merchant=payload.merchant,
                       amount=payload.amount, payload_json=body_text, signature=signature,
                       decision=decision, reason=reason, receipt_hash=receipt_hash,
                       receipt_signature=receipt_signature, result_json=result_json,
                       ref_log_id=ref_log_id, log_id=log_id)
    return log, result


def resolve_approval(db: Session, log_id: str, approve: bool, decided_by: str) -> dict:
    orig = (db.query(AuditLog)
            .filter(AuditLog.log_id == log_id, AuditLog.decision == "NEEDS_APPROVAL").first())
    if not orig:
        raise HTTPException(status_code=404, detail="Pending approval request not found.")
    if db.query(AuditLog).filter(AuditLog.ref_log_id == log_id).first():
        raise HTTPException(status_code=409, detail="This request was already resolved.")

    payload, _ = apply_pricing(ActionRequest.model_validate_json(orig.payload_json))

    if not approve:
        log = append_audit(db, agent_id=orig.agent_id, action=orig.action, merchant=orig.merchant,
                           amount=orig.amount, payload_json=orig.payload_json,
                           signature=orig.signature, decision="REJECTED_BY_HUMAN",
                           reason=f"Rejected by {decided_by}.", ref_log_id=log_id)
        return {"status": "REJECTED", "log_id": log_id, "resolution_log_id": log.log_id}

    agent = db.query(Agent).filter(Agent.agent_id == orig.agent_id).first()
    perm = find_permission(db, orig.agent_id, orig.action, orig.merchant)
    decision, reason = evaluate_policy(agent, perm, payload.model_dump(),
                                       spent_today(db, orig.agent_id, orig.merchant))
    if decision == "DENY":  # e.g. agent revoked or permission expired while waiting
        log = append_audit(db, agent_id=orig.agent_id, action=orig.action, merchant=orig.merchant,
                           amount=orig.amount, payload_json=orig.payload_json,
                           signature=orig.signature, decision="DENY",
                           reason=f"Approval blocked: {reason}", ref_log_id=log_id)
        raise HTTPException(status_code=403, detail={"decision": "DENY",
                            "reason": f"Approval blocked: {reason}", "log_id": log.log_id})

    log, result = _run_allowed(db, agent_id=orig.agent_id, perm=perm, payload=payload,
                               body_text=orig.payload_json, signature=orig.signature,
                               decision="APPROVED_BY_HUMAN",
                               reason=f"Approved by {decided_by}.", ref_log_id=log_id)
    return {"status": "APPROVED", "log_id": log_id, "resolution_log_id": log.log_id,
            "receipt_hash": log.receipt_hash, "receipt_signature": log.receipt_signature,
            "result": result}


def _chain_status(db: Session) -> dict:
    rows = [row_to_dict(r) for r in db.query(AuditLog).order_by(AuditLog.seq.asc()).all()]
    return verify_chain(rows)


# ----------------------------------------------------------------- public routes
@app.get("/")
def health():
    return {"service": "AgentRoads Gateway", "status": "ok"}


@app.get("/.well-known/agent-manifest")
def agent_manifest():
    """Machine-readable description so an agent can discover how to talk to this gateway."""
    return {
        "name": "AgentRoads Gateway",
        "version": "2.0.0",
        "auth": {
            "scheme": "ed25519-signed-body",
            "headers": {"X-Agent-ID": "registered agent id", "X-Signature": "hex Ed25519 signature of the exact request body bytes"},
            "replay_protection": ["nonce (>=8 chars, single use)", f"timestamp (unix seconds, +/-{MAX_CLOCK_SKEW_SECONDS}s)"],
        },
        "endpoints": {
            "register": "POST /v1/agents/register",
            "execute": "POST /v1/execute",
            "status": "GET /v1/status/{log_id}",
            "audit_verify": "GET /v1/audit/verify",
        },
        "upstreams": ["crustdata", "olostep"],
        "price_list": UPSTREAM_PRICES,
        "decisions": ["ALLOW", "NEEDS_APPROVAL", "DENY"],
        "gateway_public_key": gateway_public_key(),
    }


@app.get("/v1/gateway-key")
def get_gateway_key():
    return {"algorithm": "ed25519", "public_key": gateway_public_key()}


@app.post("/v1/agents/register")
def register_agent(data: AgentCreate, db: Session = Depends(get_db)):
    if db.query(Agent).filter(Agent.agent_id == data.agent_id).first():
        raise HTTPException(status_code=409, detail="agent_id already registered.")
    db.add(Agent(agent_id=data.agent_id, name=data.name, public_key=data.public_key.lower()))
    db.commit()
    return {"agent_id": data.agent_id, "name": data.name, "public_key": data.public_key.lower(),
            "message": "Agent registered. The private key never leaves the agent."}


@app.post("/v1/execute")
def execute_action(
    body: bytes = Depends(raw_body),
    x_agent_id: str = Header(...),
    x_signature: str = Header(...),
    db: Session = Depends(get_db),
):
    try:
        payload = ActionRequest.model_validate_json(body)
    except ValidationError as e:
        raise HTTPException(status_code=422,
                            detail=[{"loc": list(err["loc"]), "msg": err["msg"]} for err in e.errors()])
    body_text = body.decode("utf-8", errors="replace")
    payload, claimed_amount = apply_pricing(payload)

    # 1) Who is this? Verify the Ed25519 signature over the exact bytes received.
    agent = db.query(Agent).filter(Agent.agent_id == x_agent_id).first()
    if not agent or not verify_bytes(agent.public_key, body, x_signature):
        _deny(db, 401, x_agent_id, payload, body_text, x_signature,
              "Invalid Ed25519 signature or unknown agent.")

    # 2) Replay protection: fresh timestamp + one-time nonce.
    if abs(time.time() - payload.timestamp) > MAX_CLOCK_SKEW_SECONDS:
        _deny(db, 403, x_agent_id, payload, body_text, x_signature,
              "Stale or future timestamp (possible replay).")
    db.add(RequestNonce(agent_id=x_agent_id, nonce=payload.nonce))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        _deny(db, 403, x_agent_id, payload, body_text, x_signature,
              "Replay detected: nonce already used.")

    # 3) Policy: kill switch, scope, limits, daily budget, approval threshold.
    perm = find_permission(db, x_agent_id, payload.action, payload.merchant)
    decision, reason = evaluate_policy(agent, perm, payload.model_dump(),
                                       spent_today(db, x_agent_id, payload.merchant))

    if decision == "DENY":
        _deny(db, 403, x_agent_id, payload, body_text, x_signature, reason)

    if payload.amount != claimed_amount:
        reason += f" (gateway repriced {claimed_amount:.2f} -> {payload.amount:.2f})"

    if decision == "NEEDS_APPROVAL":
        log = append_audit(db, agent_id=x_agent_id, action=payload.action, merchant=payload.merchant,
                           amount=payload.amount, payload_json=body_text, signature=x_signature,
                           decision="NEEDS_APPROVAL", reason=reason)
        notify_approval_needed({
            "title": "Agent approval needed",
            "text": f"{x_agent_id} wants to call {payload.merchant} ({payload.amount:.2f} credits): {payload.intent_summary}",
            "log_id": log.log_id, "agent_id": x_agent_id, "merchant": payload.merchant,
            "amount": payload.amount,
            "approve_url": f"{PUBLIC_BASE_URL}/v1/approvals/{log.log_id}/approve?sig={approval_sig(log.log_id, 'approve')}",
            "reject_url": f"{PUBLIC_BASE_URL}/v1/approvals/{log.log_id}/reject?sig={approval_sig(log.log_id, 'reject')}",
        })
        return JSONResponse(status_code=202, content={
            "decision": "NEEDS_APPROVAL", "reason": reason, "log_id": log.log_id,
            "cost": payload.amount, "status_url": f"/v1/status/{log.log_id}",
        })

    log, result = _run_allowed(db, agent_id=x_agent_id, perm=perm, payload=payload,
                               body_text=body_text, signature=x_signature,
                               decision="ALLOW", reason=reason)
    return {"decision": "ALLOW", "reason": reason, "log_id": log.log_id, "cost": payload.amount,
            "receipt_hash": log.receipt_hash, "receipt_signature": log.receipt_signature,
            "result": result}


@app.get("/v1/status/{log_id}")
def get_status(log_id: str, x_agent_id: str = Header(...), db: Session = Depends(get_db)):
    """Agents poll this while a request waits for human approval."""
    orig = db.query(AuditLog).filter(AuditLog.log_id == log_id, AuditLog.agent_id == x_agent_id).first()
    if not orig:
        raise HTTPException(status_code=404, detail="Unknown log_id for this agent.")
    row = orig
    if orig.decision == "NEEDS_APPROVAL":
        res = (db.query(AuditLog).filter(AuditLog.ref_log_id == log_id)
               .order_by(AuditLog.seq.desc()).first())
        if not res:
            return {"log_id": log_id, "status": "PENDING", "reason": orig.reason}
        row = res
    return {"log_id": log_id, "status": row.decision, "reason": row.reason,
            "receipt_hash": row.receipt_hash, "receipt_signature": row.receipt_signature,
            "result": json.loads(row.result_json) if row.result_json else None}


@app.get("/v1/audit/verify")
def verify_audit(db: Session = Depends(get_db)):
    return _chain_status(db)


@app.get("/v1/approvals/{log_id}/{decision}")
def approve_via_link(log_id: str, decision: str, sig: str, db: Session = Depends(get_db)):
    """One-tap approve/reject link (sent to the phone via Bitsbee). Protected by an HMAC signature."""
    if decision not in ("approve", "reject"):
        raise HTTPException(status_code=404, detail="Unknown decision.")
    if not hmac.compare_digest(sig.encode(), approval_sig(log_id, decision).encode()):
        raise HTTPException(status_code=401, detail="Invalid approval link signature.")
    return resolve_approval(db, log_id, decision == "approve", "phone link")


# ----------------------------------------------------------------- admin routes (the human principal)
@app.post("/v1/permissions", dependencies=[Depends(require_admin)])
def grant_permission(data: PermissionCreate, db: Session = Depends(get_db)):
    if not db.query(Agent).filter(Agent.agent_id == data.agent_id).first():
        raise HTTPException(status_code=404, detail="Agent not registered.")
    if data.approval_threshold > data.max_spend_limit:
        raise HTTPException(status_code=422, detail="approval_threshold must be <= max_spend_limit.")

    wallet = db.query(Wallet).filter(Wallet.user_id == data.user_id).first()
    if not wallet:
        db.add(Wallet(user_id=data.user_id, balance=10000.0))

    # Replace only the older grant for the same (agent, action, merchant).
    for p in db.query(Permission).filter(
            Permission.agent_id == data.agent_id, Permission.allowed_action == data.allowed_action,
            Permission.allowed_merchant == data.allowed_merchant, Permission.is_revoked == False):  # noqa: E712
        p.is_revoked = True

    perm = Permission(
        permission_id=str(uuid.uuid4()), user_id=data.user_id, agent_id=data.agent_id,
        allowed_action=data.allowed_action, allowed_merchant=data.allowed_merchant,
        max_spend_limit=data.max_spend_limit, approval_threshold=data.approval_threshold,
        daily_budget=data.daily_budget, expires_at=utcnow() + timedelta(minutes=data.ttl_minutes),
    )
    db.add(perm)
    db.commit()
    return {"status": "GRANTED", "permission_id": perm.permission_id}


@app.post("/v1/wallet/topup", dependencies=[Depends(require_admin)])
def topup_wallet(data: TopUp, db: Session = Depends(get_db)):
    wallet = db.query(Wallet).filter(Wallet.user_id == data.user_id).first()
    if not wallet:
        wallet = Wallet(user_id=data.user_id, balance=0.0)
        db.add(wallet)
    wallet.balance = round((wallet.balance or 0.0) + data.amount, 2)
    db.commit()
    return {"user_id": data.user_id, "balance": wallet.balance}


@app.post("/v1/approve/{log_id}", dependencies=[Depends(require_admin)])
def approve_pending_action(log_id: str, approve: bool = True, db: Session = Depends(get_db)):
    return resolve_approval(db, log_id, approve, "dashboard")


def _set_agent_status(db: Session, agent_id: str, status: str, decision: str, reason: str):
    agent = db.query(Agent).filter(Agent.agent_id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found.")
    agent.status = status
    agent.revoked_at = utcnow() if status == "REVOKED" else None
    append_audit(db, agent_id=agent_id, action=f"agent.{decision.lower()}", merchant="-",
                 amount=0.0, payload_json="{}", signature="-", decision=decision, reason=reason)
    return {"agent_id": agent_id, "status": status}


@app.post("/v1/agents/{agent_id}/revoke", dependencies=[Depends(require_admin)])
def revoke_agent(agent_id: str, db: Session = Depends(get_db)):
    """Kill switch: the agent's very next request is denied."""
    return _set_agent_status(db, agent_id, "REVOKED", "REVOKED", "Kill switch activated.")


@app.post("/v1/agents/{agent_id}/reinstate", dependencies=[Depends(require_admin)])
def reinstate_agent(agent_id: str, db: Session = Depends(get_db)):
    return _set_agent_status(db, agent_id, "ACTIVE", "REINSTATED", "Agent reinstated by admin.")


@app.get("/v1/state", dependencies=[Depends(require_admin)])
def get_dashboard_state(db: Session = Depends(get_db)):
    logs = db.query(AuditLog).order_by(AuditLog.seq.desc()).limit(300).all()
    resolved = {r[0] for r in db.query(AuditLog.ref_log_id).filter(AuditLog.ref_log_id.isnot(None)).all()}
    pending = [row_to_dict(l) for l in
               db.query(AuditLog).filter(AuditLog.decision == "NEEDS_APPROVAL")
               .order_by(AuditLog.seq.desc()).all() if l.log_id not in resolved]
    now = utcnow()
    perms = [row_to_dict(p) for p in db.query(Permission).filter(Permission.is_revoked == False).all()  # noqa: E712
             if p.expires_at > now]
    return {
        "wallets": [row_to_dict(w) for w in db.query(Wallet).all()],
        "agents": [row_to_dict(a) for a in db.query(Agent).order_by(Agent.created_at.desc()).all()],
        "permissions": perms,
        "pending_approvals": pending,
        "audit_logs": [row_to_dict(l) for l in logs],
        "chain": _chain_status(db),
    }
