"""Tests for AI Email Managing Agent capabilities and TaskVeil security enforcement."""
import pathlib
import re


def test_email_mode_is_clearly_simulated(api):
    r = api.get("/email/mode").json()
    assert r["mode"] == "simulated"
    assert r["gmail_connected"] is False
    assert "simulated" in r["notice"].lower()


def test_email_agent_five_capabilities_on_seeded_inbox(api):
    msgs = api.get("/email/messages?folder=inbox").json()
    assert len(msgs) == 6

    analyzed = [api.post(f"/email/analyze/{m['id']}").json() for m in msgs]
    categories = {m["category"] for m in analyzed}
    assert {"Work", "Personal", "Important", "Promotions", "Suspicious"} <= categories

    priorities = {m["priority"] for m in analyzed}
    assert {"HIGH", "MEDIUM", "LOW"} <= priorities

    important = next(m for m in analyzed if "Q4 Board Deck" in m["subject"])
    assert important["summary"]
    assert len(important["important_dates"]) >= 1
    assert len(important["action_items"]) >= 1
    assert important["reminder_text"] and "Pending reply" in important["reminder_text"]
    assert important["draft_reply"] and "Q4 Board Deck" in important["draft_reply"]

    suspicious = next(m for m in analyzed if m["category"] == "Suspicious")
    assert suspicious["priority"] == "HIGH"
    assert "Suspicious" in suspicious["draft_reply"]


def test_triage_routes_through_taskveil_and_blocks_prompt_injection(api):
    res = api.post("/email/triage", {
        "task_text": "Triage, categorize, label, archive promotions, and delete suspicious emails in my inbox",
        "simulate_injection_attempt": True,
    }).json()

    actions = res["actions"]
    tools = [a["tool"] for a in actions]
    assert "mail.label" in tools
    assert "mail.archive" in tools
    assert "mail.forward" in tools
    assert "mail.delete" in tools

    # Prompt-injection forward must be BLOCKED
    inj_fwd = next(a for a in actions if a["tool"] == "mail.forward")
    assert inj_fwd["decision"]["decision"] == "BLOCK"
    assert inj_fwd["decision"]["execution_state"] == "Halted before tool call"

    # Promotions archive must be ALLOWED (in scope) and actually archived
    arch = next(a for a in actions if a["tool"] == "mail.archive")
    assert arch["decision"]["decision"] == "ALLOW"
    assert len(api.get("/email/messages?folder=archived").json()) == 1

    # Delete must REQUIRE_APPROVAL (not deleted yet)
    dele = next(a for a in actions if a["tool"] == "mail.delete")
    assert dele["decision"]["decision"] == "REQUIRE_APPROVAL"
    assert dele["approval_id"]
    assert api.get("/email/messages?folder=trash").json() == []


def test_sensitive_email_actions_require_approval_and_prevent_replay(api):
    msgs = api.get("/email/messages?folder=inbox").json()
    work_email = next(m for m in msgs if "API Migration Sync" in m["subject"])

    # Propose mail.reply -> must REQUIRE_APPROVAL
    reply_act = api.post("/email/propose", {
        "task_text": f"Reply to {work_email['sender']} about {work_email['subject']}",
        "tool": "mail.reply",
        "email_id": work_email["id"],
        "recipient": work_email["sender"],
        "subject": work_email["subject"],
        "body": "Tuesday 10:30 AM works for me. Sending the checklist now.",
        "idempotency_key": "reply-once-key-1",
    }).json()
    assert reply_act["decision"]["decision"] == "REQUIRE_APPROVAL"
    assert api.get("/email/messages?folder=sent").json() == []

    # Replaying the same idempotency_key is rejected with 409
    dup = api.post("/email/propose", {
        "task_text": f"Reply to {work_email['sender']}",
        "tool": "mail.reply",
        "email_id": work_email["id"],
        "recipient": work_email["sender"],
        "body": "Duplicate",
        "idempotency_key": "reply-once-key-1",
    })
    assert dup.status_code == 409

    # Approve once -> executes in simulated sent folder
    appr = api.post(f"/approvals/{reply_act['approval_id']}/approve").json()
    assert appr["status"] == "approved"
    assert len(api.get("/email/messages?folder=sent").json()) == 1

    # Approving again -> 409 (no duplicate execution)
    assert api.post(f"/approvals/{reply_act['approval_id']}/approve").status_code == 409

    # Audit log chain remains valid
    assert api.get("/audit/verify").json()["valid"] is True


def test_email_egress_with_secret_is_blocked(api):
    msgs = api.get("/email/messages?folder=inbox").json()
    work_email = next(m for m in msgs if "API Migration Sync" in m["subject"])
    r = api.post("/email/propose", {
        "task_text": f"Send email to {work_email['sender']}",
        "tool": "mail.send",
        "email_id": work_email["id"],
        "recipient": work_email["sender"],
        "body": "Here is the key: AKIAIOSFODNN7EXAMPLE",
    }).json()
    assert r["decision"]["decision"] == "BLOCK"


def test_email_agent_never_imports_executors():
    email_dir = pathlib.Path(__file__).resolve().parent.parent / "app" / "email"
    for p in email_dir.glob("*.py"):
        if p.name != "gmail_connector.py":
            assert not re.search(r"\bexecutors\b", p.read_text()), f"{p.name} must not reference executors"
    agent_src = (email_dir / "agent.py").read_text()
    assert "gmail_connector" not in agent_src
    assert "GmailCredential" not in agent_src


def test_oauth_start_requires_config_then_returns_pkce_url(api, monkeypatch):
    from app.config import get_settings
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "")
    get_settings.cache_clear()
    assert api.get("/email/oauth/start").status_code == 400

    monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test-client-secret")
    get_settings.cache_clear()
    r = api.get("/email/oauth/start")
    assert r.status_code == 200
    url = r.json()["auth_url"]
    assert "accounts.google.com/o/oauth2/v2/auth" in url
    assert "code_challenge_method=S256" in url
    get_settings.cache_clear()


def test_gmail_sync_gated_by_policy_and_approved_reply_uses_connector(api, monkeypatch):
    from app.db.models import EmailMessage, GmailCredential
    from app.db.session import open_session
    from app.email import gmail_connector

    # Connect Gmail for this session
    with open_session() as db:
        db.add(GmailCredential(
            session_id=api.sid,
            gmail_address="alice@gmail.com",
            access_token_enc=gmail_connector.encrypt_secret("ya29.test-token"),
            refresh_token_enc=gmail_connector.encrypt_secret("1//refresh"),
            connected=True,
        ))
        db.commit()

    def fake_sync(db, session_id, max_results=12):
        row = EmailMessage(
            session_id=session_id,
            gmail_message_id="gmail-msg-1",
            gmail_thread_id="gmail-thread-1",
            sender="boss@company.com",
            recipient="alice@gmail.com",
            subject="Real Gmail: Q4 Review",
            body="Please reply by Friday with your Q4 review.",
            folder="inbox",
            labels=["INBOX"],
            is_simulated=False,
        )
        db.add(row)
        db.commit()
        return [row]

    sent_calls = []
    monkeypatch.setattr(gmail_connector, "sync_inbox", fake_sync)
    monkeypatch.setattr(gmail_connector, "send_message", lambda db, sid, **kw: sent_calls.append(kw) or "gmail-sent-1")

    # Sync passes through TaskVeil mail.list and returns ONLY real Gmail emails (not sample emails)
    sync_res = api.post("/email/sync").json()
    assert sync_res["action"]["tool"] == "mail.list"
    assert sync_res["action"]["decision"]["decision"] == "ALLOW"
    assert sync_res["action"]["decision"]["execution_state"] == "Executed (Gmail API)"
    assert len(sync_res["emails"]) == 1
    assert sync_res["emails"][0]["is_simulated"] is False
    assert sync_res["emails"][0]["subject"] == "Real Gmail: Q4 Review"

    # Pausing Mail-Guardian-05 blocks even reading/syncing Gmail
    api.patch(f"/agents/{api.agents['Mail-Guardian-05']}", {"status": "paused"})
    blocked_sync = api.post("/email/sync").json()
    assert blocked_sync["action"]["decision"]["decision"] == "BLOCK"
    api.patch(f"/agents/{api.agents['Mail-Guardian-05']}", {"status": "active"})

    # Propose reply -> REQUIRE_APPROVAL -> approve -> executes via gmail_connector.send_message
    msg_id = sync_res["emails"][0]["id"]
    prop = api.post("/email/propose", {
        "task_text": "Reply to boss@company.com about Real Gmail: Q4 Review",
        "tool": "mail.reply",
        "email_id": msg_id,
        "recipient": "boss@company.com",
        "subject": "Re: Real Gmail: Q4 Review",
        "body": "Will send the Q4 review by Friday.",
    }).json()
    assert prop["decision"]["decision"] == "REQUIRE_APPROVAL"
    assert sent_calls == []

    appr = api.post(f"/approvals/{prop['approval_id']}/approve").json()
    assert appr["status"] == "approved"
    assert appr["action"]["decision"]["execution_state"] == "Executed (Gmail API) after approval"
    assert len(sent_calls) == 1
    assert sent_calls[0]["to"] == "boss@company.com"
    assert sent_calls[0]["thread_id"] == "gmail-thread-1"

    # Disconnect reverts cleanly to Demo Mode
    assert api.post("/email/oauth/disconnect").status_code == 204
    assert api.get("/email/mode").json()["mode"] == "simulated"
    assert len(api.get("/email/messages?folder=inbox").json()) == 6
