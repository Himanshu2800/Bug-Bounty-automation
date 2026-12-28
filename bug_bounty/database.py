"""Small SQLite/PostgreSQL DB-API bridge used by the platform and recon store.

Local development keeps SQLite. When Neon supplies DATABASE_URL (or BB_DATABASE_URL),
the same service queries run in a dedicated PostgreSQL schema per workspace/program.
"""
from __future__ import annotations

import re
import sqlite3
from typing import Any


class _Cursor:
    def __init__(self, cursor: Any = None, lastrowid: int | None = None):
        self._cursor = cursor
        self.lastrowid = lastrowid

    @property
    def rowcount(self) -> int:
        return self._cursor.rowcount if self._cursor is not None else 0

    def fetchone(self):
        return self._cursor.fetchone() if self._cursor is not None else None

    def fetchall(self):
        return self._cursor.fetchall() if self._cursor is not None else []


class DatabaseConnection:
    """Expose the small sqlite3 connection surface used by the existing services."""

    _IDENTITY_TABLES = frozenset({"runs", "audit", "assets", "events", "evidence", "scan_events"})

    def __init__(self, target: str, *, schema: str = "public"):
        self.is_postgres = target.startswith(("postgres://", "postgresql://"))
        self._row_factory = sqlite3.Row
        if self.is_postgres:
            if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,62}", schema):
                raise ValueError("invalid PostgreSQL schema name")
            import psycopg
            from psycopg.rows import dict_row

            if target.startswith("postgres://"):
                target = "postgresql://" + target[len("postgres://"):]
            self._db = psycopg.connect(target, autocommit=True, row_factory=dict_row)
            self._db.execute(f'CREATE SCHEMA IF NOT EXISTS "{schema}"')
            self._db.execute(f'SET search_path TO "{schema}"')
        else:
            self._db = sqlite3.connect(target, check_same_thread=False)
            self._db.row_factory = sqlite3.Row

    @property
    def row_factory(self):
        return self._row_factory

    @row_factory.setter
    def row_factory(self, value):
        self._row_factory = value
        if not self.is_postgres:
            self._db.row_factory = value

    def execute(self, sql: str, params=()):
        if not self.is_postgres:
            return self._db.execute(sql, params)

        statement = sql.strip()
        if statement.upper().startswith("PRAGMA "):
            return _Cursor()
        statement = re.sub(
            r"\bINTEGER\s+PRIMARY\s+KEY(?:\s+AUTOINCREMENT)?\b",
            "BIGSERIAL PRIMARY KEY",
            statement,
            flags=re.IGNORECASE,
        )
        statement = re.sub(r"\bBLOB\b", "BYTEA", statement, flags=re.IGNORECASE)
        statement = statement.replace("?", "%s")

        table_match = re.match(r"INSERT\s+INTO\s+([a-zA-Z_][a-zA-Z0-9_]*)\b", statement, re.IGNORECASE)
        returns_id = bool(
            table_match
            and table_match.group(1).lower() in self._IDENTITY_TABLES
            and " RETURNING " not in statement.upper()
        )
        if returns_id:
            statement += " RETURNING id"

        cursor = self._db.cursor()
        cursor.execute(statement, params or ())
        lastrowid = None
        if returns_id:
            row = cursor.fetchone()
            if row:
                lastrowid = row["id"]
        return _Cursor(cursor, lastrowid)

    def executescript(self, script: str) -> None:
        for statement in script.split(";"):
            if statement.strip():
                self.execute(statement)

    def commit(self) -> None:
        if not self.is_postgres:
            self._db.commit()

    def close(self) -> None:
        self._db.close()
