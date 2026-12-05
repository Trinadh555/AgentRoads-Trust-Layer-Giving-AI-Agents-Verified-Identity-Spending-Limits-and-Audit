import os
from datetime import datetime, timezone

from dotenv import load_dotenv
from sqlalchemy import (Boolean, Column, DateTime, Float, Integer, String, Text,
                        create_engine)
from sqlalchemy.orm import declarative_base, sessionmaker

load_dotenv()


def utcnow() -> datetime:
    """Naive UTC datetime (works the same on SQLite and Postgres)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./agentroads.db").strip()
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

_is_sqlite = DATABASE_URL.startswith("sqlite")
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if _is_sqlite else {},
    pool_pre_ping=True,
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class Agent(Base):
    __tablename__ = "agents"
    agent_id = Column(String, primary_key=True, index=True)
    name = Column(String, nullable=False)
    public_key = Column(Text, nullable=False)
    status = Column(String, default="ACTIVE")  # ACTIVE | REVOKED
    created_at = Column(DateTime, default=utcnow)
    revoked_at = Column(DateTime, nullable=True)


class Permission(Base):
    __tablename__ = "permissions"
    permission_id = Column(String, primary_key=True, index=True)
    user_id = Column(String, nullable=False)
    agent_id = Column(String, nullable=False, index=True)
    allowed_action = Column(String, nullable=False)
    allowed_merchant = Column(String, nullable=False)
    max_spend_limit = Column(Float, nullable=False)
    approval_threshold = Column(Float, nullable=False)
    daily_budget = Column(Float, nullable=True)
    expires_at = Column(DateTime, nullable=False)
    is_revoked = Column(Boolean, default=False)
    created_at = Column(DateTime, default=utcnow)


class Wallet(Base):
    __tablename__ = "wallets"
    user_id = Column(String, primary_key=True, index=True)
    balance = Column(Float, default=10000.0)


class RequestNonce(Base):
    """Replay protection: every signed request carries a one-time nonce."""
    __tablename__ = "request_nonces"
    agent_id = Column(String, primary_key=True)
    nonce = Column(String, primary_key=True)
    created_at = Column(DateTime, default=utcnow)


class AuditLog(Base):
    """Append-only, hash-chained. Rows are never updated; approvals add a new row."""
    __tablename__ = "audit_logs"
    log_id = Column(String, primary_key=True, index=True)
    seq = Column(Integer, unique=True, nullable=False, index=True)
    agent_id = Column(String, nullable=False, index=True)
    action = Column(String, nullable=False)
    merchant = Column(String, nullable=False)
    amount = Column(Float, nullable=False)
    payload_json = Column(Text, nullable=False)
    signature = Column(Text, nullable=False)
    # ALLOW | NEEDS_APPROVAL | DENY | APPROVED_BY_HUMAN | REJECTED_BY_HUMAN |
    # UPSTREAM_ERROR | REVOKED | REINSTATED
    decision = Column(String, nullable=False)
    reason = Column(String, nullable=True)
    receipt_hash = Column(String, nullable=True)
    receipt_signature = Column(Text, nullable=True)
    result_json = Column(Text, nullable=True)
    ref_log_id = Column(String, nullable=True, index=True)  # resolution rows point at the pending row
    prev_hash = Column(String, nullable=False)
    hash = Column(String, nullable=False)
    created_at = Column(DateTime, default=utcnow)


def init_db():
    Base.metadata.create_all(bind=engine)
