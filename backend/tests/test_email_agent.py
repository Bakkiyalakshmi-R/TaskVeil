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
        assert not re.search(r"\bexecutors\b", p.read_text()), f"{p.name} must not reference executors"
