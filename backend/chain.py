"""Hash-chained audit log: pure functions (no database imports)."""
import hashlib
import json
from datetime import datetime

GENESIS_HASH = "0" * 64

CHAIN_FIELDS = (
    "log_id", "seq", "agent_id", "action", "merchant", "amount", "decision",
    "reason", "payload_json", "signature", "receipt_hash", "receipt_signature",
    "result_json", "ref_log_id", "created_at",
)


def _norm(value):
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def compute_hash(prev_hash: str, record: dict) -> str:
    data = {k: _norm(record.get(k)) for k in CHAIN_FIELDS}
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()


def verify_chain(rows: list) -> dict:
    """rows must be ordered by seq ascending."""
    prev = GENESIS_HASH
    expected_seq = 1
    for r in rows:
        if r["seq"] != expected_seq:
            return {"ok": False, "checked": expected_seq - 1, "broken_at_seq": r["seq"],
                    "reason": "Sequence gap: a row was deleted or is missing."}
        if r["prev_hash"] != prev:
            return {"ok": False, "checked": expected_seq - 1, "broken_at_seq": r["seq"],
                    "reason": "prev_hash does not match the previous row."}
        if compute_hash(prev, r) != r["hash"]:
            return {"ok": False, "checked": expected_seq - 1, "broken_at_seq": r["seq"],
                    "reason": "Row contents were modified after being written."}
        prev = r["hash"]
        expected_seq += 1
    return {"ok": True, "checked": len(rows), "broken_at_seq": None, "reason": None}
