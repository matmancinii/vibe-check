"""
Camada de persistência do VibeCheck.

Usa sqlite3 (biblioteca padrão do Python) de propósito: nenhuma dependência
nova precisa ser instalada para ter usuários, sessões e histórico reais.
Adequado para desenvolvimento local e para começar em produção; se o
projeto crescer, trocar por Postgres é uma migração direta porque toda
a camada de acesso a dados está isolada neste módulo.
"""
import os
import sqlite3
import json
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

# Caminho configurável (útil para apontar para um volume persistente em
# Docker/produção); por padrão fica ao lado deste arquivo, como antes.
DB_PATH = Path(os.getenv("VIBECHECK_DB_PATH", str(Path(__file__).resolve().parent / "vibecheck.db")))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT,
    password_salt TEXT,
    role          TEXT NOT NULL DEFAULT 'Membro',   -- Admin | Gestor | Membro
    status        TEXT NOT NULL DEFAULT 'Pendente', -- Ativo | Pendente
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token       TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS password_tokens (
    token       TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose     TEXT NOT NULL,   -- 'invite' | 'reset'
    expires_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    repo_url       TEXT NOT NULL,
    score          INTEGER NOT NULL,
    metrics_json   TEXT NOT NULL,
    findings_json  TEXT NOT NULL,
    packages_json  TEXT NOT NULL,
    created_at     TEXT NOT NULL
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_db() as conn:
        conn.executescript(SCHEMA)


# --- Usuários ---

def count_users(conn) -> int:
    return conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]


def get_user_by_email(conn, email: str):
    return conn.execute("SELECT * FROM users WHERE email = ?", (email.lower(),)).fetchone()


def get_user_by_id(conn, user_id: int):
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def list_users(conn):
    return conn.execute("SELECT * FROM users ORDER BY created_at ASC").fetchall()


def create_user(conn, name: str, email: str, password_hash: str | None, password_salt: str | None,
                 role: str, status: str):
    cur = conn.execute(
        "INSERT INTO users (name, email, password_hash, password_salt, role, status, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (name, email.lower(), password_hash, password_salt, role, status, now_iso()),
    )
    return cur.lastrowid


def update_user_password(conn, user_id: int, password_hash: str, password_salt: str, activate: bool = False):
    if activate:
        conn.execute(
            "UPDATE users SET password_hash=?, password_salt=?, status='Ativo' WHERE id=?",
            (password_hash, password_salt, user_id),
        )
    else:
        conn.execute(
            "UPDATE users SET password_hash=?, password_salt=? WHERE id=?",
            (password_hash, password_salt, user_id),
        )


def update_member(conn, user_id: int, role: str | None, status: str | None):
    if role:
        conn.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
    if status:
        conn.execute("UPDATE users SET status=? WHERE id=?", (status, user_id))


def delete_user(conn, user_id: int):
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))


def count_admins(conn) -> int:
    return conn.execute("SELECT COUNT(*) AS c FROM users WHERE role='Admin' AND status='Ativo'").fetchone()["c"]


# --- Sessões ---

def create_session(conn, token: str, user_id: int, expires_at: str):
    conn.execute(
        "INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
        (token, user_id, now_iso(), expires_at),
    )


def get_session(conn, token: str):
    return conn.execute("SELECT * FROM sessions WHERE token = ?", (token,)).fetchone()


def delete_session(conn, token: str):
    conn.execute("DELETE FROM sessions WHERE token = ?", (token,))


# --- Tokens de senha (convite / recuperação) ---

def create_password_token(conn, token: str, user_id: int, purpose: str, expires_at: str):
    conn.execute(
        "INSERT INTO password_tokens (token, user_id, purpose, expires_at) VALUES (?, ?, ?, ?)",
        (token, user_id, purpose, expires_at),
    )


def get_password_token(conn, token: str):
    return conn.execute("SELECT * FROM password_tokens WHERE token = ?", (token,)).fetchone()


def delete_password_token(conn, token: str):
    conn.execute("DELETE FROM password_tokens WHERE token = ?", (token,))


# --- Histórico de scans ---

def save_scan(conn, user_id: int, repo_url: str, result: dict) -> int:
    cur = conn.execute(
        "INSERT INTO scans (user_id, repo_url, score, metrics_json, findings_json, packages_json, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            user_id,
            repo_url,
            result["metricas"]["pontuacao_seguranca"],
            json.dumps(result["metricas"]),
            json.dumps(result["achados_seguranca"]),
            json.dumps(result.get("pacotes_testados", [])),
            now_iso(),
        ),
    )
    return cur.lastrowid


def list_scans(conn, user_id: int | None = None):
    """Sem conceito de múltiplos workspaces ainda: todo usuário autenticado
    vê o histórico de todo o workspace (comportamento de time único),
    a não ser que user_id seja passado para filtrar apenas o próprio."""
    if user_id is not None:
        rows = conn.execute(
            "SELECT scans.*, users.name AS user_name FROM scans "
            "JOIN users ON users.id = scans.user_id "
            "WHERE scans.user_id = ? ORDER BY scans.created_at DESC", (user_id,),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT scans.*, users.name AS user_name FROM scans "
            "JOIN users ON users.id = scans.user_id "
            "ORDER BY scans.created_at DESC",
        ).fetchall()
    return rows


def get_scan(conn, scan_id: int):
    return conn.execute(
        "SELECT scans.*, users.name AS user_name FROM scans "
        "JOIN users ON users.id = scans.user_id WHERE scans.id = ?", (scan_id,),
    ).fetchone()


def delete_scan(conn, scan_id: int):
    conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
