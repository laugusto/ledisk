#!/usr/bin/env python3
"""LeDisk site server - site estatico, estatisticas e licencas.

Serve os arquivos do site (SITE_DIR) e registra em SQLite (DATA_DIR):
  - downloads: GET em /downloads/* servido com 200
  - visitas:   GET em paginas .html (e /)
Estatisticas em GET /stats com header X-LeDisk-Key (env STATS_API_KEY).
www.* redireciona 301 para o dominio sem www.

Licencas assinadas (Ed25519): POST /stripe-webhook emite a chave apos o
pagamento e envia por e-mail via relay; POST /license/issue (admin) emite
manualmente; GET /license/list (admin) lista emissoes. A chave privada
(env LICENSE_SEED_B64) nunca sai do servidor; o app so verifica.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import mimetypes
import os
import sqlite3
import threading
import time
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

PORT = int(os.environ.get("PORT") or "8080")
SITE_DIR = Path(os.environ.get("SITE_DIR") or "/app/site").resolve()
DATA_DIR = Path(os.environ.get("DATA_DIR") or "/data")
STATS_API_KEY = os.environ.get("STATS_API_KEY", "").strip()
LICENSE_SEED_B64 = os.environ.get("LICENSE_SEED_B64", "").strip()
LICENSE_ADMIN_KEY = os.environ.get("LICENSE_ADMIN_KEY", "").strip()
STRIPE_WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip()
MAIL_RELAY_URL = os.environ.get("MAIL_RELAY_URL", "https://mail.ledisk.com.br/send").strip()
MAIL_RELAY_KEY = os.environ.get("MAIL_RELAY_KEY", "").strip()
LICENSE_PRICE_CENTS = 10000  # R$ 100,00
LICENSE_CURRENCY = "brl"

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
        _db.execute(
            "CREATE TABLE IF NOT EXISTS licenses ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " email TEXT NOT NULL, license_key TEXT,"
            " source TEXT NOT NULL, session_id TEXT UNIQUE,"
            " created_ts REAL NOT NULL, emailed INTEGER NOT NULL DEFAULT 0)"
        )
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


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def sign_license(email: str, serial: int) -> str:
    from nacl.signing import SigningKey

    seed = base64.b64decode(LICENSE_SEED_B64)
    day = datetime.now(timezone.utc).strftime("%Y%m%d")
    payload = f"v1|{email}|{day}|{serial:06d}".encode("utf-8")
    signature = SigningKey(seed).sign(payload).signature
    return f"LEDISK-PRO-{_b64url(payload)}.{_b64url(signature)}"


def issue_license(email: str, source: str, session_id: str | None) -> tuple[int, str, bool]:
    """Emite (ou reaproveita, no retry do webhook) a chave. Retorna (serial, chave, ja_existia)."""
    email = email.strip().lower()
    with _db_lock:
        conn = db()
        if session_id:
            row = conn.execute(
                "SELECT id, license_key FROM licenses WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if row and row[1]:
                return row[0], row[1], True
        cur = conn.execute(
            "INSERT INTO licenses (email, source, session_id, created_ts)"
            " VALUES (?, ?, ?, ?)",
            (email, source, session_id, time.time()),
        )
        serial = cur.lastrowid
        key = sign_license(email, serial)
        conn.execute(
            "UPDATE licenses SET license_key = ? WHERE id = ?", (key, serial)
        )
        conn.commit()
        return serial, key, False


def send_license_email(email: str, key: str) -> bool:
    if not MAIL_RELAY_KEY:
        return False
    body = (
        "Olá!\n\n"
        "Pagamento confirmado. Sua licença vitalícia do LeDisk Pro é:\n\n"
        f"{key}\n\n"
        "Para ativar:\n"
        "1. Baixe o LeDisk Pro em https://ledisk.com.br\n"
        "2. Abra o app e clique em ativar a versão Pro\n"
        "3. Cole a chave acima no campo de licença e clique em Verificar / Ativar\n\n"
        "Guarde este e-mail: a chave é pessoal, vinculada a este endereço, "
        "e funciona sem internet depois de ativada.\n\n"
        "Suporte: WhatsApp (11) 99395-8783\n"
        "Equipe LeDisk Pro"
    )
    payload = json.dumps(
        {"to": email, "subject": "Sua chave LeDisk Pro Vitalícia", "body": body}
    ).encode("utf-8")
    req = urllib.request.Request(MAIL_RELAY_URL, data=payload, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("X-LeDisk-Key", MAIL_RELAY_KEY)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status == 200
    except Exception:
        return False


def mark_emailed(serial: int) -> None:
    with _db_lock:
        db().execute("UPDATE licenses SET emailed = 1 WHERE id = ?", (serial,))
        db().commit()


def verify_stripe_signature(raw_body: bytes, header: str) -> bool:
    if not STRIPE_WEBHOOK_SECRET or not header:
        return False
    parts = dict(
        item.split("=", 1) for item in header.split(",") if "=" in item
    )
    timestamp = parts.get("t", "")
    signature = parts.get("v1", "")
    if not timestamp.isdigit() or not signature:
        return False
    if abs(time.time() - int(timestamp)) > 300:
        return False
    signed = timestamp.encode("utf-8") + b"." + raw_body
    expected = hmac.new(
        STRIPE_WEBHOOK_SECRET.encode("utf-8"), signed, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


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

    def _admin_ok(self) -> bool:
        presented = self.headers.get("X-LeDisk-Key", "").strip()
        return bool(LICENSE_ADMIN_KEY) and hmac.compare_digest(
            presented, LICENSE_ADMIN_KEY
        )

    def do_POST(self) -> None:
        path = unquote(urlsplit(self.path).path)
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > 1_000_000:
            self._send_json(400, {"error": "invalid_body"})
            return
        raw = self.rfile.read(length)

        if path == "/stripe-webhook":
            self._stripe_webhook(raw)
            return

        if path == "/license/issue":
            if not self._admin_ok():
                self._send_json(401, {"error": "unauthorized"})
                return
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return
            email = str(data.get("email", "")).strip().lower()
            if "@" not in email:
                self._send_json(400, {"error": "invalid_email"})
                return
            if not LICENSE_SEED_B64:
                self._send_json(503, {"error": "license_not_configured"})
                return
            serial, key, _ = issue_license(email, "manual", None)
            emailed = False
            if data.get("send_email"):
                emailed = send_license_email(email, key)
                if emailed:
                    mark_emailed(serial)
            self._send_json(
                200,
                {"email": email, "serial": serial, "key": key, "emailed": emailed},
            )
            return

        if path == "/license/resend":
            if not self._admin_ok():
                self._send_json(401, {"error": "unauthorized"})
                return
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return
            email = str(data.get("email", "")).strip().lower()
            row = db().execute(
                "SELECT id, license_key FROM licenses WHERE email = ?"
                " AND license_key IS NOT NULL ORDER BY id DESC LIMIT 1",
                (email,),
            ).fetchone()
            if not row:
                self._send_json(404, {"error": "license_not_found"})
                return
            emailed = send_license_email(email, row[1])
            if emailed:
                mark_emailed(row[0])
            self._send_json(
                200, {"email": email, "serial": row[0], "emailed": emailed}
            )
            return

        self._send_json(404, {"error": "not_found"})

    def _stripe_webhook(self, raw: bytes) -> None:
        if not verify_stripe_signature(
            raw, self.headers.get("Stripe-Signature", "")
        ):
            self._send_json(400, {"error": "invalid_signature"})
            return
        try:
            event = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(400, {"error": "invalid_json"})
            return
        if event.get("type") != "checkout.session.completed":
            self._send_json(200, {"received": True, "ignored": True})
            return
        session = (event.get("data") or {}).get("object") or {}
        if session.get("payment_status") != "paid":
            self._send_json(200, {"received": True, "ignored": "unpaid"})
            return
        if (
            session.get("amount_total") != LICENSE_PRICE_CENTS
            or str(session.get("currency", "")).lower() != LICENSE_CURRENCY
        ):
            self._send_json(200, {"received": True, "ignored": "amount"})
            return
        email = (
            (session.get("customer_details") or {}).get("email")
            or session.get("customer_email")
            or ""
        ).strip().lower()
        if "@" not in email or not LICENSE_SEED_B64:
            self._send_json(500, {"error": "cannot_issue"})
            return
        serial, key, existed = issue_license(email, "stripe", session.get("id"))
        if send_license_email(email, key):
            mark_emailed(serial)
            self._send_json(200, {"received": True, "issued": not existed})
        else:
            # 500 faz o Stripe repetir; a emissao e idempotente por sessao.
            self._send_json(500, {"error": "email_failed"})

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

        if path == "/license/list":
            if not self._admin_ok():
                self._send_json(401, {"error": "unauthorized"})
                return
            rows = db().execute(
                "SELECT id, email, source, created_ts, emailed FROM licenses"
                " ORDER BY id DESC LIMIT 200"
            ).fetchall()
            self._send_json(
                200,
                {
                    "licenses": [
                        {
                            "serial": r[0],
                            "email": r[1],
                            "source": r[2],
                            "created_ts": r[3],
                            "emailed": bool(r[4]),
                        }
                        for r in rows
                    ]
                },
            )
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
