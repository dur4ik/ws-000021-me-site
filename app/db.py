"""SQLite-хранилище вопросов. Только стандартная библиотека."""
import os
import sqlite3
import threading
from datetime import datetime, timezone

DB_PATH = os.getenv("DB_PATH", "data/qa.db")
_lock = threading.Lock()

STATUSES = ("new", "published", "hidden")


def _conn() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    c = sqlite3.connect(DB_PATH, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


def init() -> None:
    with _lock, _conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS questions(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL DEFAULT '',
                text TEXT NOT NULL,
                answer TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'new',
                created_at TEXT NOT NULL,
                answered_at TEXT
            )"""
        )
        c.execute("CREATE INDEX IF NOT EXISTS ix_q_status ON questions(status)")
        c.execute("CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)")


def get_setting(key: str, default: str | None = None) -> str | None:
    with _lock, _conn() as c:
        r = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return r["value"] if r else default


def set_settings(**values: str) -> None:
    with _lock, _conn() as c:
        c.executemany(
            "INSERT INTO settings(key, value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            list(values.items()),
        )


def delete_settings(*keys: str) -> None:
    with _lock, _conn() as c:
        c.executemany("DELETE FROM settings WHERE key=?", [(k,) for k in keys])


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _row(r: sqlite3.Row) -> dict:
    return dict(r) if r else None


def add_question(name: str, text: str) -> dict:
    with _lock, _conn() as c:
        cur = c.execute(
            "INSERT INTO questions(name, text, created_at) VALUES(?,?,?)",
            (name, text, _now()),
        )
        return _row(c.execute("SELECT * FROM questions WHERE id=?", (cur.lastrowid,)).fetchone())


def list_published(limit: int = 50) -> list[dict]:
    with _lock, _conn() as c:
        rows = c.execute(
            "SELECT id, name, text, answer, answered_at FROM questions "
            "WHERE status='published' ORDER BY answered_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def list_by_status(status: str) -> list[dict]:
    with _lock, _conn() as c:
        order = "created_at DESC" if status != "published" else "answered_at DESC"
        rows = c.execute(
            f"SELECT * FROM questions WHERE status=? ORDER BY {order}", (status,)
        ).fetchall()
        return [dict(r) for r in rows]


def counts() -> dict:
    with _lock, _conn() as c:
        rows = c.execute("SELECT status, COUNT(*) n FROM questions GROUP BY status").fetchall()
        out = {s: 0 for s in STATUSES}
        out.update({r["status"]: r["n"] for r in rows})
        return out


def get(qid: int) -> dict | None:
    with _lock, _conn() as c:
        return _row(c.execute("SELECT * FROM questions WHERE id=?", (qid,)).fetchone())


def save_answer(qid: int, answer: str, publish: bool) -> dict | None:
    with _lock, _conn() as c:
        if publish:
            c.execute(
                "UPDATE questions SET answer=?, status='published', answered_at=? WHERE id=?",
                (answer, _now(), qid),
            )
        else:
            c.execute("UPDATE questions SET answer=? WHERE id=?", (answer, qid))
        return _row(c.execute("SELECT * FROM questions WHERE id=?", (qid,)).fetchone())


def set_status(qid: int, status: str) -> dict | None:
    if status not in STATUSES:
        raise ValueError("bad status")
    with _lock, _conn() as c:
        c.execute(
            "UPDATE questions SET status=?, answered_at=CASE WHEN ?='published' "
            "THEN COALESCE(answered_at, ?) ELSE answered_at END WHERE id=?",
            (status, status, _now(), qid),
        )
        return _row(c.execute("SELECT * FROM questions WHERE id=?", (qid,)).fetchone())


def delete(qid: int) -> bool:
    with _lock, _conn() as c:
        return c.execute("DELETE FROM questions WHERE id=?", (qid,)).rowcount > 0
