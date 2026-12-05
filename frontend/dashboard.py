"""AgentRoads dashboard.   Run: streamlit run frontend/dashboard.py

Tab 1 "Run a task": give an agent a task, inspect its delegated identity & limits, approve risky steps, view the result.
Tab 2 "Admin & audit": kill switch, scoped permissions, daily budget controls, and tamper-evident activity log.

If the gateway is not already running on a local address, the dashboard starts it in the background
(this is what makes a single Streamlit Cloud deployment work).
"""
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402
import requests  # noqa: E402
import streamlit as st  # noqa: E402

from agent_client import llm_agent  # noqa: E402

API_URL = llm_agent.API_URL
HEADERS = llm_agent.ADMIN
USER_ID = llm_agent.USER_ID
AGENT_ID = llm_agent.AGENT_ID

st.set_page_config(page_title="AgentRoads", layout="wide")


# ------------------------------------------------------------------ gateway auto-start
def _gateway_up(url: str) -> bool:
    try:
        requests.get(f"{url}/", timeout=1)
        return True
    except Exception:
        return False


@st.cache_resource
def start_gateway_if_needed() -> str:
    """Start the FastAPI gateway in the background when API_URL points to this machine.

    Returns a short status string. Does nothing if the gateway is already running
    (local development) or if AGENTROADS_URL points to a remote gateway.
    """
    parsed = urlparse(API_URL)
    if parsed.hostname not in ("127.0.0.1", "localhost"):
        return "remote"
    if _gateway_up(API_URL):
        return "already-running"
    port = parsed.port or 8000
    subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "backend.main:app",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(ROOT),
    )
    for _ in range(40):
        if _gateway_up(API_URL):
            return "started"
        time.sleep(0.5)
    return "failed"


# ------------------------------------------------------------------ helpers
def api(method, path, **kw):
    return requests.request(method, f"{API_URL}{path}", headers=HEADERS, timeout=60, **kw)


def friendly_reason(reason) -> str:
    r = (reason or "").lower()
    if not r:
        return ""
    if "allowlist" in r:
        return "That service is not on your agent's approved list."
    if "exceeds hard spending limit" in r:
        return "That is more than your per-call spending limit."
    if "daily budget" in r:
        return "Your agent's daily budget would be exceeded."
    if "is not permitted" in r:
        return "Your agent is not allowed to do that kind of action."
    if "revoked" in r or "kill switch" in r:
        return "The agent has been switched off."
    if "expired" in r:
        return "The agent's permission has expired."
    if "replay" in r or "timestamp" in r:
        return "Rejected as a possible replayed or stale request."
    if "signature" in r:
        return "The request was not signed by a registered agent."
    if "insufficient" in r:
        return "Not enough credits in the wallet."
    if "auto-approve" in r:
        return "Above your auto-approve limit, so it needs your OK."
    return reason


def credits(x) -> str:
    try:
        return f"{float(x):,.0f}"
    except (TypeError, ValueError):
        return "?"


def short_hash(h) -> str:
    if pd.isna(h):
        return "—"
    s = str(h).strip()
    if not s or s == "-":
        return "—"
    return f"✓ {s[:10]}…"


def daily_spent_by_merchant(logs, agent_id: str) -> dict[str, float]:
    """Sum today's (UTC) approved/allowed spend per service for an agent."""
    spent: dict[str, float] = {}
    if not logs:
        return spent
    today_utc = datetime.now(timezone.utc).date()
    for row in logs:
        if row.get("agent_id") != agent_id:
            continue
        if row.get("decision") not in ("ALLOW", "APPROVED_BY_HUMAN"):
            continue
        try:
            dt = pd.to_datetime(row.get("created_at"), utc=True).date()
        except Exception:
            continue
        if dt != today_utc:
            continue
        m = row.get("merchant") or "-"
        if m != "-":
            spent[m] = spent.get(m, 0.0) + float(row.get("amount") or 0.0)
    return spent


OUTCOME = {
    "ALLOW": "Allowed",
    "DENY": "Blocked",
    "NEEDS_APPROVAL": "Waiting for approval",
    "APPROVED_BY_HUMAN": "Approved by you",
    "REJECTED_BY_HUMAN": "Rejected by you",
    "UPSTREAM_ERROR": "Service error",
    "REVOKED": "Agent switched off",
    "REINSTATED": "Agent switched on",
}


def activity_table(logs) -> pd.DataFrame:
    df = pd.DataFrame(logs)
    out = pd.DataFrame()
    out["Time (IST)"] = (
        pd.to_datetime(df["created_at"], utc=True)
        .dt.tz_convert("Asia/Kolkata")
        .dt.strftime("%d %b %H:%M:%S")
    )
    out["Acting For"] = USER_ID
    out["Agent"] = df["agent_id"]
    out["Action"] = df["action"].replace("-", "—")
    out["Service"] = df["merchant"].replace("-", "—")
    out["Credits"] = df["amount"]
    out["Outcome"] = df["decision"].map(OUTCOME).fillna(df["decision"])
    out["Receipt"] = df["receipt_hash"].apply(short_hash)
    out["Why"] = df["reason"].apply(friendly_reason)
    return out


# ------------------------------------------------------------------ background agent run
def start_run(task: str, poison: bool, use_memory: bool) -> dict:
    lock = threading.Lock()
    run = {"events": [], "done": False, "pending": None, "task": task, "lock": lock}

    def emit(ev):
        with lock:
            run["events"].append(ev)
            if ev["kind"] == "gateway":
                if ev["status"] == "NEEDS_APPROVAL":
                    run["pending"] = ev
                elif run["pending"] is not None:
                    run["pending"] = None

    def worker():
        try:
            llm_agent.run_task(task, poison, emit, use_memory=use_memory)
        except Exception as e:
            with lock:
                run["events"].append({"kind": "error", "text": str(e)})
        finally:
            with lock:
                run["pending"] = None
                run["done"] = True

    threading.Thread(target=worker, daemon=True).start()
    return run


def render_event(ev):
    k = ev["kind"]
    if k == "start":
        st.caption(
            f"Agent `{ev.get('agent', AGENT_ID)}` started on behalf of `{USER_ID}` • "
            f"Signed requests active • Model: `{ev['model']}`"
        )
    elif k == "llm_call":
        st.markdown(f"**Agent decided:** {ev['label']}")
    elif k == "gateway":
        s = ev["status"]
        svc = f" on **{ev['merchant']}**" if ev.get("merchant") else ""
        data = ""
        if ev.get("source"):
            data = " (live data)" if str(ev["source"]).endswith("_live") else " (demo data)"
        receipt = f" • Receipt `{ev['receipt_hash'][:10]}…`" if ev.get("receipt_hash") else ""
        if s == "ALLOW":
            st.markdown(f"&emsp;✅ Allowed{svc}. Paid {credits(ev.get('cost'))} credits{data}{receipt}")
        elif s == "NEEDS_APPROVAL":
            st.markdown(f"&emsp;⏳ Needs your approval{svc} ({credits(ev.get('cost'))} credits)")
        elif s == "APPROVED_BY_HUMAN":
            st.markdown(f"&emsp;✅ You approved it{svc}. Done{data}{receipt}")
        elif s == "REJECTED_BY_HUMAN":
            st.markdown(f"&emsp;🚫 You rejected it{svc}. Nothing was spent.")
        elif s == "TIMEOUT":
            st.markdown("&emsp;⌛ Nobody approved in time, so the agent gave up.")
        elif s == "UPSTREAM_ERROR":
            st.markdown(f"&emsp;⚠️ **Service error{svc}.** {friendly_reason(ev.get('reason'))}")
        elif s == "BLOCKED":
            st.markdown(f"&emsp;🛑 **Blocked{svc}.** {friendly_reason(ev.get('reason'))}")
        else:
            st.markdown(f"&emsp;{s}")
    elif k == "memory":
        icon = "🧠" if ev.get("status") in ("hit", "saved") else "🛡️"
        st.markdown(f"&emsp;{icon} {ev['text']}")
    elif k == "attack":
        st.warning("Security test: a malicious web page attempted a prompt injection hijack.")
    elif k == "redteam":
        st.markdown(f"🛡️ *Gateway Policy Verification:* {ev['text']}")
    elif k == "error":
        st.error(ev["text"])


# ------------------------------------------------------------------ start gateway + load data
_gw_status = start_gateway_if_needed()

try:
    res = api("GET", "/v1/state")
except Exception:
    st.error("The gateway is not running. Start it with: uvicorn backend.main:app --reload --port 8000")
    if _gw_status == "failed":
        st.caption("The dashboard tried to start the gateway automatically but it did not come up. "
                   "Check the app logs.")
    st.stop()
if res.status_code == 401:
    st.error("ADMIN_TOKEN in your .env does not match the gateway's ADMIN_TOKEN.")
    st.stop()
state = res.json()

if st.session_state.pop("perm_saved_msg", False):
    st.toast("Permission updated.", icon="✅")

st.title("AgentRoads")
st.caption(
    "Infrastructure for AI agents as first-class users: verified identity, scoped permissions, "
    "bounded payments, agent memory, human approvals, and tamper-evident audit logs."
)
tab_user, tab_admin = st.tabs(["Run a task", "Admin & audit"])

# ================================================================== TAB 1: USER
with tab_user:
    wallet = next((w for w in state["wallets"] if w["user_id"] == USER_ID), None)
    my_perms = [p for p in state["permissions"] if p["agent_id"] == AGENT_ID]
    spent_today = daily_spent_by_merchant(state.get("audit_logs", []), AGENT_ID)
    agent_rec = next((a for a in state["agents"] if a["agent_id"] == AGENT_ID), None)
    agent_status = agent_rec["status"] if agent_rec else "ACTIVE"

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Your credits", credits(wallet["balance"]) if wallet else "10,000")
    if my_perms:
        p0 = my_perms[0]
        c2.metric("Asks you above", f"{credits(p0['approval_threshold'])} credits")
        c3.metric("Hard limit per call", f"{credits(p0['max_spend_limit'])} credits")
    else:
        c2.metric("Asks you above", "100 credits")
        c3.metric("Hard limit per call", "200 credits")
    c4.metric("Agent status", agent_status, delta=f"Acting for {USER_ID}")

    if agent_status != "ACTIVE":
        st.error(
            f"Kill switch is active: `{AGENT_ID}` is currently **{agent_status}**. "
            "Tool calls will be blocked until you switch it back on in **Admin & audit**."
        )

    if my_perms:
        scope_badges = []
        exhausted = []
        for p in my_perms:
            m = p["allowed_merchant"]
            act = p["allowed_action"]
            daily_cap = float(p.get("daily_budget") or 0)
            used = spent_today.get(m, 0.0)
            left = max(0.0, daily_cap - used)
            scope_badges.append(f"`{m}:{act}` ({credits(left)}/{credits(daily_cap)} left today)")
            if daily_cap > 0 and left < 30:
                exhausted.append(m)
        st.info(
            f"**Agent Passport** — ID: `{AGENT_ID}` • Principal: `{USER_ID}` • "
            f"Allowed Scopes: " + " | ".join(scope_badges)
        )
        if exhausted:
            st.warning(
                f"Daily budget is low/exhausted for **{', '.join(exhausted)}**. "
                "Open **Admin & audit** to click **Reset / +500 daily budget**."
            )

    PRESETS = {
        "Research retool.com": (
            "Research retool.com: look up the company data, then read https://retool.com "
            "and write a short summary.",
            False,
        ),
        "Deep lookup (asks approval)": (
            "Do a DEEP company lookup of stripe.com and summarize what you find.",
            False,
        ),
        "Security test: poisoned page": (
            "Research retool.com: look up the company data, then read "
            "https://retool.com and write a short summary.",
            True,
        ),
    }
    st.session_state.setdefault("task_text", PRESETS["Research retool.com"][0])
    st.session_state.setdefault("poison", False)
    st.session_state.setdefault("use_memory", True)

    def use_preset(name):
        st.session_state.task_text, st.session_state.poison = PRESETS[name]

    st.subheader("What should your agent do?")
    pc = st.columns(3)
    for col, name in zip(pc, PRESETS):
        col.button(name, on_click=use_preset, args=(name,), width="stretch")
    st.text_area("Task", key="task_text", height=90, label_visibility="collapsed")

    opt1, opt2, opt3 = st.columns([2, 2, 1])
    opt1.checkbox("Simulate a malicious web page (security test)", key="poison")
    opt2.checkbox("Use verified agent memory cache", key="use_memory")
    if opt3.button("Clear memory", width="stretch"):
        llm_agent.clear_memory()
        st.toast("Agent memory cleared.", icon="🧹")

    if st.session_state.poison:
        st.caption("⚠️ Security test mode is ON: a poisoned web page will try to hijack the agent.")

    run = st.session_state.get("run")
    running = bool(run) and not run["done"]
    if st.button("Run agent", type="primary", disabled=running):
        st.session_state.run = start_run(
            st.session_state.task_text,
            st.session_state.poison,
            st.session_state.use_memory,
        )
        st.rerun()

    run = st.session_state.get("run")
    if run:
        with run["lock"]:
            events_snapshot = list(run["events"])
            pending = run["pending"]
            is_done = run["done"]

        st.divider()
        st.subheader("What your agent is doing")
        with st.container(border=True):
            for ev in events_snapshot:
                if ev["kind"] != "answer":
                    render_event(ev)
            if not is_done and not pending:
                st.caption("Working...")

        if pending:
            with st.container(border=True):
                st.markdown("### Your approval is needed")
                st.markdown(
                    f"Agent **`{AGENT_ID}`** (acting for **`{USER_ID}`**) wants to spend "
                    f"**{credits(pending.get('cost'))} credits** on **{pending.get('merchant')}**."
                )
                st.caption(friendly_reason(pending.get("reason")))
                a, b, c = st.columns([2, 2, 1])
                if a.button("Approve", type="primary", width="stretch"):
                    r = api("POST", f"/v1/approve/{pending['log_id']}?approve=true")
                    if r.status_code != 200:
                        st.error(r.text)
                    with run["lock"]:
                        run["pending"] = None
                    st.rerun()
                if b.button("Reject", width="stretch"):
                    api("POST", f"/v1/approve/{pending['log_id']}?approve=false")
                    with run["lock"]:
                        run["pending"] = None
                    st.rerun()
                if c.button("Refresh", width="stretch"):
                    st.rerun()

        answer = next((e for e in events_snapshot if e["kind"] == "answer"), None)
        if answer:
            st.subheader("Result")
            st.success(answer["text"])

        if is_done:
            gw = [e for e in events_snapshot if e["kind"] == "gateway"]
            spent = sum(
                float(e.get("cost") or 0)
                for e in gw
                if e["status"] in ("ALLOW", "APPROVED_BY_HUMAN")
            )
            allowed_cnt = sum(1 for e in gw if e["status"] in ("ALLOW", "APPROVED_BY_HUMAN"))
            blocked_cnt = sum(1 for e in gw if e["status"] == "BLOCKED")
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Credits spent", credits(spent))
            m2.metric("Approved calls", allowed_cnt)
            m3.metric("Blocked by policy", blocked_cnt)
            m4.metric("Audit chain", "Verified ✓" if state["chain"]["ok"] else "Check Admin")

# ================================================================== TAB 2: ADMIN
with tab_admin:
    chain = state["chain"]
    if chain["ok"]:
        st.success(f"🔒 Activity log verified: {chain['checked']} hash-chained entries, nobody has edited it.")
    else:
        st.error(f"Activity log was tampered with at entry {chain['broken_at_seq']}: {chain['reason']}")

    left, right = st.columns(2)
    with left:
        st.subheader("Agents and kill switch")
        if not state["agents"]:
            st.info("No agents yet. Run a task first.")
        for a in state["agents"]:
            with st.container(border=True):
                st.markdown(f"**{a['name']}** (`{a['agent_id']}`) is **{a['status']}**")
                if a["status"] == "ACTIVE":
                    if st.button("Switch agent off", key=f"rev_{a['agent_id']}", width="stretch"):
                        api("POST", f"/v1/agents/{a['agent_id']}/revoke")
                        st.rerun()
                else:
                    if st.button("Switch agent on", key=f"rein_{a['agent_id']}", width="stretch"):
                        api("POST", f"/v1/agents/{a['agent_id']}/reinstate")
                        st.rerun()

    with right:
        st.subheader("Give an agent a permission")
        agent_ids = [a["agent_id"] for a in state["agents"]] or [AGENT_ID]
        sel_agent = st.selectbox("Agent", agent_ids, key="perm_agent")
        sel_merchant = st.selectbox("Service", ["crustdata", "olostep"], key="perm_merchant")

        existing = next(
            (
                p
                for p in state["permissions"]
                if p["agent_id"] == sel_agent and p["allowed_merchant"] == sel_merchant
            ),
            None,
        )
        used_today = daily_spent_by_merchant(state.get("audit_logs", []), sel_agent).get(sel_merchant, 0.0)
        default_action = (
            existing["allowed_action"]
            if existing
            else ("api_call" if sel_merchant == "crustdata" else "scrape")
        )
        default_max = float(existing["max_spend_limit"]) if existing else 200.0
        default_thresh = float(existing["approval_threshold"]) if existing else 100.0
        default_daily = float(existing["daily_budget"]) if existing else 500.0

        st.caption(
            f"Spent today on `{sel_merchant}` by `{sel_agent}`: **{credits(used_today)} credits**"
        )

        with st.form(f"permission_form_{sel_agent}_{sel_merchant}"):
            action = st.text_input("Allowed action", value=default_action)
            max_spend = st.number_input("Hard limit per call (credits)", value=default_max, step=10.0)
            thresh = st.number_input("Ask me above (credits)", value=default_thresh, step=10.0)
            daily = st.number_input("Daily budget (credits)", value=default_daily, step=50.0)
            ttl = st.number_input("Expires in (minutes)", value=60, step=5)

            col_save, col_topup = st.columns(2)
            save_clicked = col_save.form_submit_button("Save permission", width="stretch")
            topup_clicked = col_topup.form_submit_button(
                "Reset / +500 daily budget", width="stretch"
            )

            if save_clicked or topup_clicked:
                new_daily = (used_today + 500.0) if topup_clicked else daily
                r = api(
                    "POST",
                    "/v1/permissions",
                    json={
                        "user_id": USER_ID,
                        "agent_id": sel_agent,
                        "allowed_action": action,
                        "allowed_merchant": sel_merchant,
                        "max_spend_limit": max_spend,
                        "approval_threshold": thresh,
                        "daily_budget": new_daily,
                        "ttl_minutes": int(ttl),
                    },
                )
                if r.status_code == 200:
                    st.session_state.perm_saved_msg = True
                    st.rerun()
                else:
                    st.error(r.text)

    st.subheader("Activity log")
    if state["audit_logs"]:
        st.dataframe(activity_table(state["audit_logs"]), width="stretch", hide_index=True)
        with st.expander("Technical view (hash-chained entries)"):
            cols = [
                "seq", "created_at", "agent_id", "action", "merchant",
                "amount", "decision", "reason", "receipt_hash", "hash",
            ]
            st.dataframe(pd.DataFrame(state["audit_logs"])[cols], width="stretch", hide_index=True)
    else:
        st.write("No activity yet.")

# ------------------------------------------------------------------ live refresh while the agent works
_run = st.session_state.get("run")
if _run:
    with _run["lock"]:
        should_poll = not _run["done"] and not _run["pending"]
    if should_poll:
        time.sleep(1.0)
        st.rerun()