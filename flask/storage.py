import sqlite3
from datetime import datetime, timezone

from pki_paths import DB_PATH, FLASK_DATA_DIR

SCHEMA = """
CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL,
    cn TEXT NOT NULL,
    cert_type TEXT NOT NULL,
    category TEXT NOT NULL,
    subject TEXT,
    issuer TEXT,
    serial TEXT,
    certificate_path TEXT NOT NULL UNIQUE,
    key_path TEXT,
    csr_path TEXT,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_connection() -> sqlite3.Connection:
    FLASK_DATA_DIR.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db() -> None:
    with get_connection() as connection:
        connection.executescript(SCHEMA)


def upsert_certificate(record: dict) -> None:
    payload = {
        "label": record["label"],
        "cn": record["cn"],
        "cert_type": record["cert_type"],
        "category": record["category"],
        "subject": record.get("subject"),
        "issuer": record.get("issuer"),
        "serial": record.get("serial"),
        "certificate_path": record["certificate_path"],
        "key_path": record.get("key_path"),
        "csr_path": record.get("csr_path"),
        "revoked": int(record.get("revoked", 0)),
        "created_at": record.get("created_at") or utc_now(),
        "updated_at": record.get("updated_at") or utc_now(),
    }
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO certificates (
                label, cn, cert_type, category, subject, issuer, serial,
                certificate_path, key_path, csr_path, revoked, created_at, updated_at
            ) VALUES (
                :label, :cn, :cert_type, :category, :subject, :issuer, :serial,
                :certificate_path, :key_path, :csr_path, :revoked, :created_at, :updated_at
            )
            ON CONFLICT(certificate_path) DO UPDATE SET
                label=excluded.label,
                cn=excluded.cn,
                cert_type=excluded.cert_type,
                category=excluded.category,
                subject=excluded.subject,
                issuer=excluded.issuer,
                serial=excluded.serial,
                key_path=excluded.key_path,
                csr_path=excluded.csr_path,
                revoked=excluded.revoked,
                updated_at=excluded.updated_at;
            """,
            payload,
        )


def list_certificates() -> list[sqlite3.Row]:
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM certificates ORDER BY created_at DESC, id DESC"
        ).fetchall()
    return rows


def get_certificate(certificate_path: str):
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM certificates WHERE certificate_path = ?",
            (certificate_path,),
        ).fetchone()
    return row


def get_certificate_by_id(record_id: int):
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM certificates WHERE id = ?",
            (record_id,),
        ).fetchone()
    return row


def mark_revoked(certificate_path: str) -> None:
    with get_connection() as connection:
        connection.execute(
            "UPDATE certificates SET revoked = 1, updated_at = ? WHERE certificate_path = ?",
            (utc_now(), certificate_path),
        )


def summary() -> dict:
    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN category = 'root' THEN 1 ELSE 0 END) AS root_count,
                SUM(CASE WHEN category = 'intermediate' THEN 1 ELSE 0 END) AS intermediate_count,
                SUM(CASE WHEN category = 'leaf' THEN 1 ELSE 0 END) AS leaf_count,
                SUM(CASE WHEN revoked = 1 THEN 1 ELSE 0 END) AS revoked_count
            FROM certificates
            """
        ).fetchone()
    return dict(rows) if rows else {"total": 0, "root_count": 0, "intermediate_count": 0, "leaf_count": 0, "revoked_count": 0}
