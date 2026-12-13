from __future__ import annotations

import secrets
from typing import TypedDict


class SessionData(TypedDict):
    user: str | None
    csrf: str
    created: int


class SessionStore:
    def __init__(self) -> None:
        self.sessions: dict[str, SessionData] = {}
        self._created_counter = 0

    def start(self) -> str:
        sid = secrets.token_urlsafe(24)
        while sid in self.sessions:
            sid = secrets.token_urlsafe(24)
        self._created_counter += 1
        self.sessions[sid] = {
            "user": None,
            "csrf": secrets.token_urlsafe(24),
            "created": self._created_counter,
        }
        return sid

    def adopt(self, sid: str) -> str:
        if sid in self.sessions:
            return sid
        return self.start()

    def rotate(self, sid: str) -> str:
        old = self.sessions.get(sid)
        if old is None:
            return self.start()
        new_sid = secrets.token_urlsafe(24)
        while new_sid in self.sessions:
            new_sid = secrets.token_urlsafe(24)
        self.destroy(sid)
        self._created_counter += 1
        self.sessions[new_sid] = {
            "user": old["user"],
            "csrf": secrets.token_urlsafe(24),
            "created": self._created_counter,
        }
        return new_sid

    def destroy(self, sid: str) -> None:
        self.sessions.pop(sid, None)

    def clear(self) -> None:
        self.sessions.clear()

    def get(self, sid: str) -> SessionData | None:
        return self.sessions.get(sid)

    def set_user(self, sid: str, username: str) -> None:
        session = self.sessions.get(sid)
        if session is not None:
            session["user"] = username

    def get_user(self, sid: str) -> str | None:
        session = self.sessions.get(sid)
        return session["user"] if session is not None else None

    def get_csrf(self, sid: str) -> str:
        session = self.sessions.get(sid)
        if session is None:
            return ""
        return session["csrf"]

    def is_valid(self, sid: str) -> bool:
        return sid in self.sessions

    def set_csrf(self, sid: str, token: str) -> None:
        session = self.sessions.get(sid)
        if session is not None:
            session["csrf"] = token

    def count(self) -> int:
        return len(self.sessions)

    def sids(self) -> tuple[str, ...]:
        return tuple(sorted(self.sessions))

    def active_users(self) -> tuple[str, ...]:
        users = {str(session["user"]) for session in self.sessions.values() if session["user"] is not None}
        return tuple(sorted(users))
