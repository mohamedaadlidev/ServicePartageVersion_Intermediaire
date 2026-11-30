"""SQLite schemas, requests connections and audit helpers."""
import sqlite3
import time
from flask import current_app, g

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_value TEXT NOT NULL,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS certificates (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  cert_path TEXT NOT NULL,
  private_key_path TEXT NOT NULL,
  serial_number TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS documents (
  id TEXT PRIMARY KEY,
  owner_id INTEGER NOT NULL REFERENCES users(id),
  name TEXT NOT NULL,
  disk_path TEXT NOT NULL,
  nonce BLOB NOT NULL,
  wrapped_key BLOB NOT NULL,
  sha256 TEXT NOT NULL,
  signature BLOB NOT NULL,
  size INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS shares (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  document_id TEXT NOT NULL REFERENCES documents(id),
  user_id INTEGER NOT NULL REFERENCES users(id),
  note TEXT NOT NULL DEFAULT '',
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(document_id, user_id)
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id),
  username TEXT NOT NULL DEFAULT '',
  event_type TEXT NOT NULL,
  outcome TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  document_id TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit(id DESC);
CREATE INDEX IF NOT EXISTS idx_share_access ON shares(user_id,document_id,active);
"""


def init_db(db_path):
    con = sqlite3.connect(db_path)
    con.executescript(SCHEMA)
    con.close()


def db():
    if 'conn' not in g:
        g.conn = sqlite3.connect(current_app.config['DATABASE'], timeout=10)
        g.conn.row_factory = sqlite3.Row
        g.conn.execute('PRAGMA foreign_keys=ON')
    return g.conn


def close_db(_=None):
    con = g.pop('conn', None)
    if con is not None:
        con.close()


def audit(event_type, outcome, user=None, username='', detail='', document_id=None):
    con = db()
    if user is not None:
        username = user['username']
    con.execute('INSERT INTO audit(user_id, username, event_type, outcome, detail, document_id) VALUES(?,?,?,?,?,?)',
                (user['id'] if user is not None else None, username, event_type, outcome,
                 detail[:250], document_id))
    con.commit()
