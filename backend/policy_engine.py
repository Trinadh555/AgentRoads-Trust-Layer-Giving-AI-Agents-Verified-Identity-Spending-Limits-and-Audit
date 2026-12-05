from datetime import datetime, timezone


def evaluate_policy(agent, permission, request_payload: dict, spent_today: float = 0.0) -> tuple:
    """Returns (decision, reason). decision: ALLOW | NEEDS_APPROVAL | DENY."""
    if not agent or agent.status != "ACTIVE":
        return "DENY", "Agent is revoked or inactive."

    if not permission or permission.is_revoked:
        return "DENY", "No active delegated permission found for this agent."

    expires_at = permission.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) > expires_at:
        return "DENY", "Delegated permission has expired."

    if request_payload["action"] != permission.allowed_action:
        return "DENY", f"Action '{request_payload['action']}' is not permitted."

    if request_payload["merchant"] != permission.allowed_merchant:
        return "DENY", f"Merchant '{request_payload['merchant']}' is not in the allowlist."

    amount = float(request_payload["amount"])
    if amount <= 0:
        return "DENY", "Amount must be positive."

    if amount > float(permission.max_spend_limit):
        return "DENY", f"Amount {amount:.2f} exceeds hard spending limit of {permission.max_spend_limit:.2f}."

    daily_budget = getattr(permission, "daily_budget", None)
    if daily_budget is not None and spent_today + amount > float(daily_budget):
        return "DENY", (f"Daily budget exceeded: spent {spent_today:.2f} + {amount:.2f} "
                        f"> {float(daily_budget):.2f}.")

    if amount > float(permission.approval_threshold):
        return "NEEDS_APPROVAL", (f"Amount {amount:.2f} exceeds auto-approve threshold "
                                  f"of {permission.approval_threshold:.2f}.")

    return "ALLOW", "Verified within all intent and spending guardrails."
