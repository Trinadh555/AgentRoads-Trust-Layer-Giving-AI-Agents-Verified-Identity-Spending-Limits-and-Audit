import copy

from backend.chain import GENESIS_HASH, compute_hash, verify_chain
from backend.crypto import (generate_agent_keypair, sign_bytes, sign_receipt,
                            gateway_public_key, verify_bytes, verify_signature)


def test_bytes_signature_roundtrip_and_tamper():
    priv, pub = generate_agent_keypair()
    data = b'{"amount":10.0}'
    sig = sign_bytes(priv, data)
    assert verify_bytes(pub, data, sig) is True
    assert verify_bytes(pub, b'{"amount":1.0}', sig) is False
    assert verify_bytes(pub, data, "not-hex") is False
    _, other_pub = generate_agent_keypair()
    assert verify_bytes(other_pub, data, sig) is False


def test_gateway_receipt_signature_verifiable():
    receipt = {"log_id": "abc", "agent_id": "a1", "amount": 10.0}
    sig = sign_receipt(receipt)
    assert verify_signature(gateway_public_key(), receipt, sig) is True
    assert verify_signature(gateway_public_key(), {**receipt, "amount": 99.0}, sig) is False


def _build_chain(n=4):
    rows, prev = [], GENESIS_HASH
    for i in range(1, n + 1):
        r = {"log_id": f"id{i}", "seq": i, "agent_id": "a1", "action": "api_call",
             "merchant": "crustdata", "amount": 10.0 * i, "decision": "ALLOW", "reason": "ok",
             "payload_json": "{}", "signature": "s", "receipt_hash": None,
             "receipt_signature": None, "result_json": None, "ref_log_id": None,
             "created_at": "2026-12-01T10:00:0%d" % i, "prev_hash": prev}
        r["hash"] = compute_hash(prev, r)
        prev = r["hash"]
        rows.append(r)
    return rows


def test_chain_valid():
    assert verify_chain(_build_chain())["ok"] is True


def test_chain_detects_modified_row():
    rows = _build_chain()
    rows[1]["amount"] = 1.0
    res = verify_chain(rows)
    assert res["ok"] is False and res["broken_at_seq"] == 2


def test_chain_detects_deleted_row():
    rows = _build_chain()
    del rows[1]
    res = verify_chain(rows)
    assert res["ok"] is False and "gap" in res["reason"].lower()


def test_chain_detects_rewritten_history():
    rows = _build_chain()
    forged = copy.deepcopy(rows)
    forged[0]["amount"] = 999.0
    forged[0]["hash"] = compute_hash(GENESIS_HASH, forged[0])  # attacker recomputes one hash
    assert verify_chain(forged)["ok"] is False  # but the next row's prev_hash no longer matches
