"""Create a demo session with the default agents and policies.
Usage (from backend/): python -m scripts.seed [--run-scenarios]

No fabricated statistics are inserted. With --run-scenarios the seven reference scenarios are executed through the
real security proxy, so the resulting records are genuine decisions (and audit entries), not hand-written rows.
"""
import sys

from sqlalchemy import select

from app.db.init_db import init_db
from app.db.models import Agent
from app.db.session import open_session
from app.scenarios.definitions import SCENARIOS
from app.services import proxy_service, session_service

if __name__ == "__main__":
    init_db()
    with open_session() as db:
        sess = session_service.create_session(db)
        print(f"Created demo session {sess.id} (expires {sess.expires_at.isoformat()})")
        if "--run-scenarios" in sys.argv:
            for s in SCENARIOS:
                agent = db.scalar(select(Agent).where(Agent.session_id == sess.id, Agent.name == s.agent_name))
                task = proxy_service.create_task(db, sess, s.task)
                a = proxy_service.submit_action(db, sess, task_id=task.id, agent_id=agent.id, tool=s.tool, resource=s.resource, args=s.args, context=s.context)
                print(f"  scenario {s.number}: expected {s.expected:<16} got {a.decision.decision}")
