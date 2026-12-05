"""Ed25519 helpers: agent request signing + gateway receipt signing."""
import hashlib
import json
import os
from functools import lru_cache

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519


def generate_agent_keypair() -> tuple[str, str]:
    """Returns (private_key_hex, public_key_hex)."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    return (
        private_key.private_bytes_raw().hex(),
        private_key.public_key().public_bytes_raw().hex(),
    )


def canonical_bytes(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


# --- raw-bytes signing (the gateway verifies exactly what was sent) ---
def sign_bytes(private_key_hex: str, data: bytes) -> str:
    key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
    return key.sign(data).hex()


def verify_bytes(public_key_hex: str, data: bytes, signature_hex: str) -> bool:
    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        pub.verify(bytes.fromhex(signature_hex), data)
        return True
    except (InvalidSignature, ValueError):
        return False


# --- dict signing (canonical JSON), kept for tests and receipts ---
def sign_payload(private_key_hex: str, payload: dict) -> str:
    return sign_bytes(private_key_hex, canonical_bytes(payload))


def verify_signature(public_key_hex: str, payload: dict, signature_hex: str) -> bool:
    return verify_bytes(public_key_hex, canonical_bytes(payload), signature_hex)


def generate_receipt_hash(agent_id: str, payload: dict, signature_hex: str) -> str:
    record = f"{agent_id}:{json.dumps(payload, sort_keys=True)}:{signature_hex}"
    return hashlib.sha256(record.encode("utf-8")).hexdigest()


# --- gateway identity: signs receipts so anyone can verify "the gateway approved this" ---
@lru_cache(maxsize=1)
def _gateway_keys() -> tuple[str, str]:
    env_priv = os.getenv("GATEWAY_PRIVATE_KEY", "").strip()
    if env_priv:
        key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(env_priv))
        return env_priv, key.public_key().public_bytes_raw().hex()
    # No key configured: ephemeral key (receipts can't be verified after a restart).
    return generate_agent_keypair()


def gateway_public_key() -> str:
    return _gateway_keys()[1]


def sign_receipt(receipt: dict) -> str:
    return sign_payload(_gateway_keys()[0], receipt)
