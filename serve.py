#!/usr/bin/env python3
"""LeDisk site server - site estatico + estatistica de downloads (stdlib).

Serve os arquivos do site (SITE_DIR) e registra em SQLite (DATA_DIR):
  - downloads: GET em /downloads/* servido com 200
  - visitas:   GET em paginas .html (e /)
Estatisticas em GET /stats com header X-LeDisk-Key (env STATS_API_KEY).
www.* redireciona 301 para o dominio sem www.
"""

from __future__ import annotations

import hmac
import json
import mimetypes
import os
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

PORT = int(os.environ.get("PORT") or "8080")
SITE_DIR = Path(os.environ.get("SITE_DIR") or "/app/site").resolve()
DATA_DIR = Path(os.environ.get("DATA_DIR") or "/data")
STATS_API_KEY = os.environ.get("STATS_API_KEY", "").strip()

BLOCKED_NAMES = {"serve.py", "Dockerfile", ".dockerignore", "CNAME", "_headers"}
BOT_MARKERS = (
    "bot", "crawl", "spider", "slurp", "bingpreview", "facebookexternalhit",
    "whatsapp", "telegram", "curl", "wget", "python-requests", "headless",
    "monitor", "uptime",
)

_db_lock = threading.Lock()
_db: sqlite3.Connection | None = None


def db() -> sqlite3.Connection:
    global _db
    if _db is None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        _db = sqlite3.connect(DATA_DIR / "stats.db", check_same_thread=False)
        _db.execute(
            "CREATE TABLE IF NOT EXISTS events ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " ts REAL NOT NULL, kind TEXT NOT NULL, path TEXT NOT NULL,"
            " ip TEXT, ua TEXT, referer TEXT, is_bot INTEGER NOT NULL DEFAULT 0)"
        )
        _db.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts)")
        _db.commit()
    return _db


def record(kind: str, path: str, ip: str, ua: str, referer: str) -> None:
    is_bot = 1 if any(m in ua.lower() for m in BOT_MARKERS) else 0
    with _db_lock:
        db().execute(
            "INSERT INTO events (ts, kind, path, ip, ua, referer, is_bot)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (time.time(), kind, path, ip, ua[:300], referer[:300], is_bot),
        )
        db().commit()


def stats() -> dict:
    conn = db()
    out: dict = {}
    for kind in ("download", "pageview"):
        total, humans, uniq = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(is_bot = 0), 0), COUNT(DISTINCT ip)"
            " FROM events WHERE kind = ?",
            (kind,),
        ).fetchone()
        by_path = conn.execute(
            "SELECT path, COUNT(*), COALESCE(SUM(is_bot = 0), 0) FROM events"
            " WHERE kind = ? GROUP BY path ORDER BY COUNT(*) DESC LIMIT 20",
            (kind,),
        ).fetchall()
        by_day = conn.execute(
            "SELECT date(ts, 'unixepoch', '-3 hours') AS d, COUNT(*),"
            " COALESCE(SUM(is_bot = 0), 0) FROM events WHERE kind = ?"
            " AND ts > strftime('%s', 'now', '-30 days')"
            " GROUP BY d ORDER BY d",
            (kind,),
        ).fetchall()
        out[kind + "s"] = {
            "total": total,
            "human": humans,
            "unique_ips": uniq,
            "by_path": [
                {"path": p, "total": t, "human": h} for p, t, h in by_path
            ],
            "by_day_30d": [
                {"date": d, "total": t, "human": h} for d, t, h in by_day
            ],
        }
    return out


class SiteHandler(BaseHTTPRequestHandler):
    server_version = "LeDiskSite/1.0"

    def _client_ip(self) -> str:
        return (
            self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            or self.client_address[0]
        )

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def do_HEAD(self) -> None:
        self._handle()

    def do_GET(self) -> None:
        self._handle()

    def _handle(self) -> None:
        host = self.headers.get("Host", "").split(":")[0].lower()
        path = unquote(urlsplit(self.path).path)

        if host.startswith("www."):
            self.send_response(301)
            self.send_header("Location", f"https://{host[4:]}{self.path}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if path == "/health":
            self._send_json(200, {"ok": True})
            return

        if path == "/stats":
            presented = self.headers.get("X-LeDisk-Key", "").strip()
            if not STATS_API_KEY or not hmac.compare_digest(presented, STATS_API_KEY):
                self._send_json(401, {"error": "unauthorized"})
                return
            self._send_json(200, stats())
            return

        if path == "/":
            path = "/index.html"

        # Resolve dentro do SITE_DIR, sem traversal nem arquivos internos.
        rel = path.lstrip("/")
        if (
            not rel
            or rel.split("/")[0].startswith(".")
            or Path(rel).name in BLOCKED_NAMES
        ):
            self._send_json(404, {"error": "not_found"})
            return
        target = (SITE_DIR / rel).resolve()
        if SITE_DIR not in target.parents and target != SITE_DIR:
            self._send_json(404, {"error": "not_found"})
            return
        if target.is_dir():
            target = target / "index.html"
        if not target.is_file():
            self._send_json(404, {"error": "not_found"})
            return

        data = target.read_bytes()
        mime = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if mime.startswith("text/") or mime in ("application/xml",):
            mime += "; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        if target.suffix == ".html":
            self.send_header("Cache-Control", "no-cache")
        elif path.startswith("/downloads/"):
            self.send_header("Cache-Control", "public, max-age=86400")
            self.send_header(
                "Content-Disposition", f'attachment; filename="{target.name}"'
            )
        else:
            self.send_header("Cache-Control", "public, max-age=3600")
        self.end_headers()

        # Registra antes de enviar o corpo: se o cliente abortar o
        # download no meio, a contagem nao se perde.
        if self.command == "GET":
            ua = self.headers.get("User-Agent", "")
            referer = self.headers.get("Referer", "")
            if path.startswith("/downloads/"):
                record("download", path, self._client_ip(), ua, referer)
            elif target.suffix == ".html":
                record("pageview", path, self._client_ip(), ua, referer)

        if self.command != "HEAD":
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def log_message(self, format: str, *args) -> None:
        return


if __name__ == "__main__":
    db()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), SiteHandler)
    print(f"LeDisk site listening on {PORT} (site={SITE_DIR}, data={DATA_DIR})", flush=True)
    server.serve_forever()
