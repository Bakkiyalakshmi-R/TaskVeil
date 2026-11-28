"""Simulated tools. They never touch the real filesystem, network, mail system or databases.

They are reachable ONLY through proxy_service (which calls `execute` after an ALLOW / valid approval).
Nothing else in the application imports this module; a test enforces that.
"""
from __future__ import annotations

_FIXTURE_FILES = {
    "/docs/project_report.pdf": "Q4 project report (fixture, 4 pages)",
    "/docs/project_notes.md": "Project notes (fixture, 3 action items)",
}


def execute(tool: str, resource: str) -> str:
    """Returns a short, non-sensitive description of the simulated result."""
    if tool == "fs.read":
        return f"Simulated read: {_FIXTURE_FILES.get(resource, 'fixture file')}"
    if tool == "text.summarize":
        return "Simulated summary produced from provided text"
    if tool == "markdown.format":
        return "Simulated markdown formatting applied"
    if tool == "mail.send":
        return "Simulated email queued (nothing was sent)"
    if tool == "db.export_csv":
        return "Simulated export prepared (no data left the system)"
    if tool == "git.diff":
        return "Simulated repository diff (fixture)"
    return "No simulated executor for this tool; nothing was executed"
