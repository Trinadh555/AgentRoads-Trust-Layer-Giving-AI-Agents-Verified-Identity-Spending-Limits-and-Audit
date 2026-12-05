"""Best-effort approval notification (Bitsbee Ops webhook). Never blocks the gateway."""
import os

import requests


def notify_approval_needed(info: dict) -> bool:
    url = os.getenv("BITSBEE_WEBHOOK_URL", "").strip()
    if not url:
        return False
    try:
        resp = requests.post(url, json=info, timeout=5)
        return resp.status_code < 400
    except Exception:
        return False
