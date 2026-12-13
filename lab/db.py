from __future__ import annotations

import hashlib
import secrets
import sqlite3
import threading
from collections.abc import Iterable
from typing import Any

from lab.config import LabSettings, load_settings


class LabState:
    def __init__(self, settings: LabSettings | None = None) -> None:
        self.settings = settings or load_settings()
        self.connection = sqlite3.connect(":memory:", check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.passwords = {
            "user_a": self.settings.user_a_password,
            "user_b": self.settings.user_b_password,
            "admin": self.settings.admin_password,
        }
        self.seed()

    def seed(self) -> None:
        with self.lock:
            self.connection.executescript(
                """
                DROP TABLE IF EXISTS guestbook;
                DROP TABLE IF EXISTS orders;
                DROP TABLE IF EXISTS documents;
                DROP TABLE IF EXISTS articles;
                DROP TABLE IF EXISTS products;
                DROP TABLE IF EXISTS items;
                DROP TABLE IF EXISTS users;
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    password_salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    email TEXT NOT NULL,
                    bio TEXT NOT NULL
                );
                CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL);
                CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL);
                CREATE TABLE articles (id INTEGER PRIMARY KEY, title TEXT NOT NULL, author TEXT NOT NULL);
                CREATE TABLE orders (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, marker TEXT NOT NULL);
                CREATE TABLE documents (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, marker TEXT NOT NULL);
                CREATE TABLE guestbook (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, message TEXT NOT NULL);
                """
            )
            self._seed_users()
            self._seed_items()
            self._seed_products()
            self._seed_articles()
            self._seed_orders()
            self._seed_documents()
            self.connection.executemany(
                "INSERT INTO guestbook(username, message) VALUES (?, ?)",
                (("alice", "Welcome to the lab"), ("bob", "FlaskProof is local only")),
            )
            self.connection.commit()

    def reset(self) -> None:
        self.seed()

    def execute(self, sql: str, parameters: Iterable[Any] = ()) -> list[sqlite3.Row]:
        with self.lock:
            cursor = self.connection.execute(sql, tuple(parameters))
            self.connection.commit()
            return list(cursor.fetchall())

    def authenticate(self, username: str, password: str) -> sqlite3.Row | None:
        rows = self.execute("SELECT * FROM users WHERE username = ?", (username,))
        if not rows:
            return None
        row = rows[0]
        candidate = self._hash_password(password, str(row["password_salt"]))
        if not secrets.compare_digest(candidate, str(row["password_hash"])):
            return None
        return row

    def get_user(self, username: str) -> sqlite3.Row | None:
        rows = self.execute("SELECT * FROM users WHERE username = ?", (username,))
        return rows[0] if rows else None

    def update_email(self, username: str, email: str) -> None:
        self.execute("UPDATE users SET email = ? WHERE username = ?", (email, username))

    def update_bio(self, username: str, bio: str) -> None:
        self.execute("UPDATE users SET bio = ? WHERE username = ?", (bio, username))

    def add_guestbook_message(self, username: str, message: str) -> None:
        self.execute(
            "INSERT INTO guestbook(username, message) VALUES (?, ?)",
            (username, message),
        )

    def guestbook_messages(self) -> list[sqlite3.Row]:
        return self.execute("SELECT * FROM guestbook ORDER BY id")

    def get_order(self, order_id: int) -> sqlite3.Row | None:
        rows = self.execute("SELECT * FROM orders WHERE id = ?", (order_id,))
        return rows[0] if rows else None

    def get_document(self, document_id: int) -> sqlite3.Row | None:
        rows = self.execute("SELECT * FROM documents WHERE id = ?", (document_id,))
        return rows[0] if rows else None

    def _seed_users(self) -> None:
        seeds = (
            (1, "user_a", "user_a", "user-a@example.invalid", "bio-a"),
            (2, "user_b", "user_b", "user-b@example.invalid", "bio-b"),
            (3, "admin", "admin", "admin@example.invalid", "bio-admin"),
        )
        for user_id, username, role, email, bio in seeds:
            salt = secrets.token_hex(16)
            password = self.passwords[username]
            password_hash = self._hash_password(password, salt)
            self.connection.execute(
                "INSERT INTO users(id, username, password_salt, password_hash, role, email, bio) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (user_id, username, salt, password_hash, role, email, bio),
            )

    def _seed_items(self) -> None:
        items = (
            (1, "Lamp", "Desk lamp"),
            (2, "Chair", "Office chair"),
            (3, "Desk", "Writing desk"),
            (4, "Notebook", "Plain notebook"),
            (5, "Pen", "Blue pen"),
        )
        self.connection.executemany("INSERT INTO items(id, name, description) VALUES (?, ?, ?)", items)

    def _seed_products(self) -> None:
        products = (
            (1, "Python Guide", "books"),
            (2, "SQLite Guide", "books"),
            (3, "Security Notes", "books"),
            (4, "Hammer", "tools"),
            (5, "Screwdriver", "tools"),
        )
        self.connection.executemany("INSERT INTO products(id, name, category) VALUES (?, ?, ?)", products)

    def _seed_articles(self) -> None:
        articles = ((1, "First post", "alice"), (2, "Local lab", "alice"), (3, "Security", "bob"), (4, "Testing", "bob"))
        self.connection.executemany("INSERT INTO articles(id, title, author) VALUES (?, ?, ?)", articles)

    def _seed_orders(self) -> None:
        self.connection.executemany(
            "INSERT INTO orders(id, owner, marker) VALUES (?, ?, ?)",
            ((1, "user_a", "ORDER-A-1-MARKER"), (2, "user_b", "ORDER-B-2-MARKER")),
        )

    def _seed_documents(self) -> None:
        self.connection.executemany(
            "INSERT INTO documents(id, owner, marker) VALUES (?, ?, ?)",
            ((3, "user_a", "DOC-A-3-MARKER"), (7, "user_b", "DOC-B-7-MARKER")),
        )

    @staticmethod
    def _hash_password(password: str, salt: str) -> str:
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000).hex()
