from __future__ import annotations


class AppError(Exception):
    """An error safe to show to the client. Never put secrets or raw user content in `message`."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def not_found(what: str) -> AppError:
    return AppError(404, "not_found", f"{what} not found.")
