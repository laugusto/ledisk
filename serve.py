#!/usr/bin/env python3
"""LeDisk site server - site estatico, estatisticas e licencas.

Serve os arquivos do site (SITE_DIR) e registra em SQLite (DATA_DIR):
  - downloads: GET em /downloads/* servido com 200
  - visitas:   GET em paginas .html (e /)
Estatisticas em GET /stats com header X-LeDisk-Key (env STATS_API_KEY).
www.* redireciona 301 para o dominio sem www.

Pesquisa de feedback e funil anonimo: POST /feedback e POST /evento
(publicos, com rate limit por IP); GET /feedback/list e GET /funil
(admin). Sem dados pessoais: so motivo, texto livre opcional, versao,
plataforma e nome do evento/faixa de arquivos encontrados.

Licencas assinadas (Ed25519): POST /stripe-webhook emite a chave apos o
pagamento e envia por e-mail via relay; POST /license/issue (admin) emite
manualmente; GET /license/list (admin) lista emissoes; POST
/license/restore devolve a chave ja emitida para quem prova, com um
access_token Google verificado no userinfo, ser dono do e-mail da
compra (troca de maquina/reinstalacao sem colar a chave). A chave
privada (env LICENSE_SEED_B64) nunca sai do servidor; o app so verifica.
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
import urllib.error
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
FEEDBACK_MOTIVOS = {
    "preco_alto", "nao_achei_arquivos", "nao_precisei_mais",
    "medo_pagar", "nao_entendi", "outro",
}
FUNIL_EVENTOS = {
    "app_abriu", "varredura_iniciada", "varredura_concluida",
    "limite_atingido", "clicou_comprar", "ativou_licenca",
    "clique_whatsapp",
}
# Faixas de arquivos da varredura + origem do clique no WhatsApp
# ("site" = clique real no botao do site; "teste" = verificacao,
# fora da metrica do resumo diario).
FUNIL_FAIXAS = {"", "0", "1-10", "11-100", "100+", "site", "teste"}
RATE_LIMIT_POR_HORA = 20
_rate_lock = threading.Lock()
_rate_hits: dict[str, list[float]] = {}


def rate_limit_ok(ip: str) -> bool:
    agora = time.time()
    with _rate_lock:
        hits = [h for h in _rate_hits.get(ip, []) if agora - h < 3600]
        if len(hits) >= RATE_LIMIT_POR_HORA:
            _rate_hits[ip] = hits
            return False
        hits.append(agora)
        _rate_hits[ip] = hits
        return True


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
        _db.execute(
            "CREATE TABLE IF NOT EXISTS feedback ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " ts REAL NOT NULL, origem TEXT NOT NULL, motivo TEXT NOT NULL,"
            " texto TEXT, versao TEXT, plataforma TEXT)"
        )
        _db.execute(
            "CREATE TABLE IF NOT EXISTS funil_eventos ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " ts REAL NOT NULL, evento TEXT NOT NULL, faixa TEXT,"
            " versao TEXT, plataforma TEXT)"
        )
        _db.execute(
            "CREATE INDEX IF NOT EXISTS idx_funil_ts ON funil_eventos(ts)")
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


def _campo(data: dict, nome: str, maximo: int) -> str:
    valor = data.get(nome, "")
    return str(valor).strip()[:maximo] if valor is not None else ""


def gravar_feedback(data: dict) -> str | None:
    """Retorna erro ou None. Motivo de lista fechada, texto ate 1000."""
    origem = _campo(data, "origem", 10)
    motivo = _campo(data, "motivo", 40)
    texto = _campo(data, "texto", 1000)
    if origem not in ("app", "site"):
        return "invalid_origem"
    if motivo not in FEEDBACK_MOTIVOS:
        return "invalid_motivo"
    with _db_lock:
        db().execute(
            "INSERT INTO feedback (ts, origem, motivo, texto, versao, plataforma)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (time.time(), origem, motivo, texto or None,
             _campo(data, "versao", 20) or None,
             _campo(data, "plataforma", 20) or None),
        )
        db().commit()
    return None


def gravar_evento(data: dict) -> str | None:
    evento = _campo(data, "evento", 40)
    faixa = _campo(data, "faixa", 10)
    if evento not in FUNIL_EVENTOS:
        return "invalid_evento"
    if faixa not in FUNIL_FAIXAS:
        return "invalid_faixa"
    # Clique no WhatsApp so aceita a origem; os demais eventos nao
    # usam faixa de origem.
    if evento == "clique_whatsapp" and faixa not in ("site", "teste"):
        return "invalid_faixa"
    if evento != "clique_whatsapp" and faixa in ("site", "teste"):
        return "invalid_faixa"
    with _db_lock:
        db().execute(
            "INSERT INTO funil_eventos (ts, evento, faixa, versao, plataforma)"
            " VALUES (?, ?, ?, ?, ?)",
            (time.time(), evento, faixa or None,
             _campo(data, "versao", 20) or None,
             _campo(data, "plataforma", 20) or None),
        )
        db().commit()
    return None


def feedback_list() -> dict:
    conn = db()
    rows = conn.execute(
        "SELECT id, ts, origem, motivo, texto, versao, plataforma"
        " FROM feedback ORDER BY id DESC LIMIT 200"
    ).fetchall()
    por_motivo = conn.execute(
        "SELECT motivo, origem, COUNT(*) FROM feedback"
        " GROUP BY motivo, origem ORDER BY COUNT(*) DESC"
    ).fetchall()
    return {
        "total": conn.execute("SELECT COUNT(*) FROM feedback").fetchone()[0],
        "por_motivo": [
            {"motivo": m, "origem": o, "total": n} for m, o, n in por_motivo
        ],
        "feedbacks": [
            {"id": r[0], "ts": r[1], "origem": r[2], "motivo": r[3],
             "texto": r[4], "versao": r[5], "plataforma": r[6]}
            for r in rows
        ],
    }


def funil() -> dict:
    conn = db()
    por_evento = conn.execute(
        "SELECT evento, COUNT(*) FROM funil_eventos GROUP BY evento"
    ).fetchall()
    por_dia = conn.execute(
        "SELECT date(ts, 'unixepoch', '-3 hours') AS d, evento, COUNT(*)"
        " FROM funil_eventos"
        " WHERE ts > strftime('%s', 'now', '-30 days')"
        " GROUP BY d, evento ORDER BY d, evento"
    ).fetchall()
    faixas = conn.execute(
        "SELECT faixa, COUNT(*) FROM funil_eventos"
        " WHERE evento = 'varredura_concluida' GROUP BY faixa"
    ).fetchall()
    por_dia_faixa = conn.execute(
        "SELECT date(ts, 'unixepoch', '-3 hours') AS d, evento, faixa,"
        " COUNT(*) FROM funil_eventos"
        " WHERE ts > strftime('%s', 'now', '-30 days')"
        " GROUP BY d, evento, faixa ORDER BY d, evento, faixa"
    ).fetchall()
    return {
        "por_evento": {e: n for e, n in por_evento},
        "varredura_concluida_faixas": {(f or ""): n for f, n in faixas},
        "por_dia_30d": [
            {"date": d, "evento": e, "total": n} for d, e, n in por_dia
        ],
        "por_dia_faixa_30d": [
            {"date": d, "evento": e, "faixa": f or "", "total": n}
            for d, e, f, n in por_dia_faixa
        ],
    }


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


GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo"


def google_email_from_token(access_token: str) -> tuple[str | None, str | None]:
    """Verifica o access_token no userinfo do Google.

    Retorna (email_verificado, None) ou (None, erro), com erro em
    {"invalid_token", "google_unavailable"}. Nunca confia em e-mail
    declarado pelo cliente; o token nao e logado nem gravado.
    """
    req = urllib.request.Request(GOOGLE_USERINFO_URL, method="GET")
    req.add_header("Authorization", f"Bearer {access_token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            if resp.status != 200:
                return None, "google_unavailable"
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code in (400, 401, 403):
            return None, "invalid_token"
        return None, "google_unavailable"
    except Exception:
        return None, "google_unavailable"
    if not isinstance(data, dict):
        return None, "google_unavailable"
    verified = data.get("email_verified")
    if verified is not True and str(verified).lower() != "true":
        return None, "invalid_token"
    email = str(data.get("email", "")).strip().lower()
    if "@" not in email:
        return None, "invalid_token"
    return email, None


def restore_license(access_token: str) -> tuple[int, dict]:
    """Devolve a chave ja emitida para o e-mail verificado do token.

    Mesma chave/serial da emissao original, sem emitir nova. Sem
    licenca para o e-mail, responde pro_lifetime=false sem revelar
    nada sobre outras contas.
    """
    email, erro = google_email_from_token(access_token)
    if erro == "invalid_token":
        return 401, {"error": "invalid_token"}
    if erro or not email:
        return 502, {"error": "google_unavailable"}
    row = db().execute(
        "SELECT id, license_key FROM licenses WHERE email = ?"
        " AND license_key IS NOT NULL ORDER BY id DESC LIMIT 1",
        (email,),
    ).fetchone()
    if not row:
        return 200, {"ok": True, "pro_lifetime": False}
    return 200, {
        "ok": True,
        "pro_lifetime": True,
        "email": email,
        "serial": row[0],
        "key": row[1],
    }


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

        if path == "/license/restore":
            # Mesmo limite dos demais endpoints publicos, em balde
            # proprio para nao competir com feedback/funil.
            if not rate_limit_ok("restore:" + self._client_ip()):
                self._send_json(429, {"error": "rate_limited"})
                return
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return
            token = data.get("access_token") if isinstance(data, dict) else None
            if not isinstance(token, str) or not token.strip() or len(token) > 4096:
                self._send_json(400, {"error": "invalid_token"})
                return
            status, payload = restore_license(token.strip())
            self._send_json(status, payload)
            return

        if path in ("/feedback", "/evento"):
            if not self.rate_limit_publico():
                return
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return
            if not isinstance(data, dict):
                self._send_json(400, {"error": "invalid_json"})
                return
            erro = gravar_feedback(data) if path == "/feedback" else gravar_evento(data)
            if erro:
                self._send_json(400, {"error": erro})
            else:
                self._send_json(200, {"ok": True})
            return

        self._send_json(404, {"error": "not_found"})

    def rate_limit_publico(self) -> bool:
        if rate_limit_ok(self._client_ip()):
            return True
        self._send_json(429, {"error": "rate_limited"})
        return False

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

        if path in ("/feedback/list", "/funil"):
            if not self._admin_ok():
                self._send_json(401, {"error": "unauthorized"})
                return
            self._send_json(
                200, feedback_list() if path == "/feedback/list" else funil())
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
