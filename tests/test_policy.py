from datetime import datetime, timedelta, timezone

from backend.crypto import generate_agent_keypair, sign_payload, verify_signature
from backend.policy_engine import evaluate_policy


class DummyObj:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


def _perm(**over):
    base = dict(
        is_revoked=False,
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        allowed_action="book_flight", allowed_merchant="IndiGo",
        max_spend_limit=2000.0, approval_threshold=1500.0, daily_budget=None,
    )
    base.update(over)
    return DummyObj(**base)


def _req(amount=500.0, merchant="IndiGo", action="book_flight"):
    return {"action": action, "merchant": merchant, "amount": amount}


ACTIVE = DummyObj(status="ACTIVE")


def test_tampered_payload_signature_fails():
    priv, pub = generate_agent_keypair()
    original = {"action": "book_flight", "merchant": "IndiGo", "amount": 1000.0}
    sig = sign_payload(priv, original)
    tampered = {"action": "book_flight", "merchant": "IndiGo", "amount": 9000.0}
    assert verify_signature(pub, tampered, sig) is False


def test_expired_permission_denied():
    perm = _perm(expires_at=datetime.now(timezone.utc) - timedelta(minutes=5))
    decision, reason = evaluate_policy(ACTIVE, perm, _req())
    assert decision == "DENY" and "expired" in reason.lower()


def test_unauthorized_merchant_denied():
    decision, reason = evaluate_policy(ACTIVE, _perm(), _req(merchant="UnknownAir"))
    assert decision == "DENY" and "allowlist" in reason.lower()


def test_revoked_agent_denied():
    decision, reason = evaluate_policy(DummyObj(status="REVOKED"), _perm(), _req())
    assert decision == "DENY" and "revoked" in reason.lower()


def test_hard_limit_denied():
    decision, reason = evaluate_policy(ACTIVE, _perm(), _req(amount=5000.0))
    assert decision == "DENY" and "exceeds hard" in reason.lower()


def test_needs_approval_between_threshold_and_limit():
    decision, _ = evaluate_policy(ACTIVE, _perm(), _req(amount=1800.0))
    assert decision == "NEEDS_APPROVAL"


def test_allow_under_threshold():
    decision, _ = evaluate_policy(ACTIVE, _perm(), _req(amount=1000.0))
    assert decision == "ALLOW"


def test_daily_budget_enforced():
    perm = _perm(daily_budget=1500.0)
    decision, reason = evaluate_policy(ACTIVE, perm, _req(amount=700.0), spent_today=900.0)
    assert decision == "DENY" and "daily budget" in reason.lower()
    decision, _ = evaluate_policy(ACTIVE, perm, _req(amount=500.0), spent_today=900.0)
    assert decision == "ALLOW"


def test_no_permission_denied():
    decision, _ = evaluate_policy(ACTIVE, None, _req())
    assert decision == "DENY"
