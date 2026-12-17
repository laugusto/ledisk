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
manualmente; GET /license/list (admin) lista emissoes. A licenca vale
em UMA maquina por vez (hash do identificador de hardware, nunca o
valor bruto): POST /license/activate vincula ao colar a chave,
/license/check confere ao abrir conectado, /license/restore devolve
a chave para quem prova, com access_token Google verificado no
userinfo, ser dono do e-mail da compra, /license/transfer transfere
com confirmacao (limite de 3 a cada 90 dias), codigo por e-mail em
/license/transfer-code/* transfere sem Google, e /license/deactivate
libera a maquina atual. A chave privada (env LICENSE_SEED_B64) nunca
sai do servidor; o app so verifica.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import mimetypes
import os
import secrets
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
        # Licenca vale em UMA maquina por vez. machine_hash e o
        # SHA-256 do identificador de hardware (nunca o valor bruto).
        _db.execute(
            "CREATE TABLE IF NOT EXISTS license_activations ("
            " serial INTEGER PRIMARY KEY, machine_hash TEXT NOT NULL,"
            " activated_ts REAL NOT NULL, updated_ts REAL NOT NULL)"
        )
        _db.execute(
            "CREATE TABLE IF NOT EXISTS license_transfers ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT, serial INTEGER NOT NULL,"
            " from_hash TEXT, to_hash TEXT NOT NULL, via TEXT NOT NULL,"
            " ts REAL NOT NULL)"
        )
        _db.execute(
            "CREATE TABLE IF NOT EXISTS license_transfer_codes ("
            " serial INTEGER PRIMARY KEY, code_hash TEXT NOT NULL,"
            " expires_ts REAL NOT NULL, attempts INTEGER NOT NULL,"
            " requested_ts REAL NOT NULL, requests INTEGER NOT NULL DEFAULT 1)"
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


def send_email(email: str, subject: str, body: str) -> bool:
    if not MAIL_RELAY_KEY:
        return False
    payload = json.dumps(
        {"to": email, "subject": subject, "body": body}
    ).encode("utf-8")
    req = urllib.request.Request(MAIL_RELAY_URL, data=payload, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("X-LeDisk-Key", MAIL_RELAY_KEY)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status == 200
    except Exception:
        return False


def send_license_email(email: str, key: str) -> bool:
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
    return send_email(email, "Sua chave LeDisk Pro Vitalícia", body)


def send_transfer_code_email(email: str, code: str) -> bool:
    body = (
        "Olá!\n\n"
        "Você pediu para transferir sua licença vitalícia do LeDisk Pro "
        "para outro computador.\n\n"
        f"Código de transferência: {code}\n\n"
        "Digite o código no LeDisk Pro do computador novo. Ele vale por "
        "15 minutos. Ao transferir, o computador antigo perde o acesso "
        "Pro na próxima vez que abrir o app conectado.\n\n"
        "Se não foi você, ignore este e-mail: nada muda.\n\n"
        "Suporte: WhatsApp (11) 99395-8783\n"
        "Equipe LeDisk Pro"
    )
    return send_email(email, "Código de transferência LeDisk Pro", body)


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


TRANSFER_LIMIT = 3
TRANSFER_WINDOW_DAYS = 90
CODE_TTL_SECONDS = 900
CODE_MAX_ATTEMPTS = 5
CODE_MAX_REQUESTS_PER_HOUR = 3


def _valid_machine_hash(value) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        return None
    return value


def _b64url_decode(text: str) -> bytes | None:
    try:
        pad = "=" * (-len(text) % 4)
        return base64.urlsafe_b64decode(text + pad)
    except Exception:
        return None


def parse_license_key(key: str) -> tuple[str, int] | None:
    """Confere a assinatura da chave e devolve (email, serial)."""
    if not isinstance(key, str) or not LICENSE_SEED_B64:
        return None
    rest = key.strip()
    if not rest.startswith("LEDISK-PRO-"):
        return None
    payload_b64, sep, sig_b64 = rest[len("LEDISK-PRO-"):].partition(".")
    if not sep:
        return None
    payload = _b64url_decode(payload_b64)
    signature = _b64url_decode(sig_b64)
    if payload is None or signature is None or len(signature) != 64:
        return None
    try:
        from nacl.signing import SigningKey

        verify_key = SigningKey(base64.b64decode(LICENSE_SEED_B64)).verify_key
        verify_key.verify(payload, signature)
    except Exception:
        return None
    parts = payload.decode("utf-8", "replace").split("|")
    if len(parts) != 4 or parts[0] != "v1" or "@" not in parts[1]:
        return None
    try:
        serial = int(parts[3])
    except ValueError:
        return None
    return parts[1].strip().lower(), serial


def _license_row_by_key(key: str):
    parsed = parse_license_key(key)
    if not parsed:
        return None
    email, serial = parsed
    row = db().execute(
        "SELECT id, email, license_key FROM licenses WHERE id = ?",
        (serial,),
    ).fetchone()
    if not row or row[1] != email or row[2] != key.strip():
        return None
    return row


def _license_row_by_email(email: str):
    return db().execute(
        "SELECT id, email, license_key FROM licenses WHERE email = ?"
        " AND license_key IS NOT NULL ORDER BY id DESC LIMIT 1",
        (email,),
    ).fetchone()


def _activation(serial: int):
    return db().execute(
        "SELECT machine_hash FROM license_activations WHERE serial = ?",
        (serial,),
    ).fetchone()


def _bind_machine(serial: int, machine_hash: str) -> None:
    now = time.time()
    with _db_lock:
        db().execute(
            "INSERT INTO license_activations"
            " (serial, machine_hash, activated_ts, updated_ts)"
            " VALUES (?, ?, ?, ?)"
            " ON CONFLICT(serial) DO UPDATE SET"
            " machine_hash = excluded.machine_hash,"
            " updated_ts = excluded.updated_ts",
            (serial, machine_hash, now, now),
        )
        db().commit()


def _transfers_in_window(serial: int) -> int:
    since = time.time() - TRANSFER_WINDOW_DAYS * 86400
    return db().execute(
        "SELECT COUNT(*) FROM license_transfers WHERE serial = ? AND ts > ?",
        (serial, since),
    ).fetchone()[0]


def _do_transfer(serial: int, from_hash: str, to_hash: str, via: str) -> bool:
    """Transfere respeitando o limite. False = limite atingido."""
    if _transfers_in_window(serial) >= TRANSFER_LIMIT:
        return False
    with _db_lock:
        db().execute(
            "INSERT INTO license_transfers (serial, from_hash, to_hash, via, ts)"
            " VALUES (?, ?, ?, ?, ?)",
            (serial, from_hash, to_hash, via, time.time()),
        )
        db().commit()
    _bind_machine(serial, to_hash)
    return True


def activate_license(key: str, machine_hash: str) -> tuple[int, dict]:
    """Colar a chave: vincula se livre/mesma maquina; outra maquina recusa."""
    row = _license_row_by_key(key)
    if not row:
        return 401, {"error": "invalid_key"}
    current = _activation(row[0])
    if current and current[0] != machine_hash:
        return 409, {"error": "active_elsewhere", "active_elsewhere": True}
    _bind_machine(row[0], machine_hash)
    return 200, {"ok": True, "pro_lifetime": True, "email": row[1]}


def check_license(key: str, machine_hash: str) -> tuple[int, dict]:
    """Conferencia online ao abrir conectado.

    Sem vinculo (licenca antiga): vincula esta maquina (migracao).
    Mesma maquina: segue Pro. Outra maquina: foi transferida, o app
    desativa localmente.
    """
    row = _license_row_by_key(key)
    if not row:
        return 401, {"error": "invalid_key"}
    current = _activation(row[0])
    if not current:
        _bind_machine(row[0], machine_hash)
        return 200, {"ok": True, "pro_lifetime": True}
    if current[0] == machine_hash:
        return 200, {"ok": True, "pro_lifetime": True}
    return 200, {"ok": True, "pro_lifetime": False, "active_elsewhere": True}


def deactivate_license(key: str, machine_hash: str) -> tuple[int, dict]:
    """Desativar neste computador libera a licenca na hora."""
    row = _license_row_by_key(key)
    if not row:
        return 401, {"error": "invalid_key"}
    current = _activation(row[0])
    if current and current[0] == machine_hash:
        with _db_lock:
            db().execute(
                "DELETE FROM license_activations WHERE serial = ?", (row[0],)
            )
            db().commit()
        return 200, {"ok": True, "deactivated": True}
    return 200, {"ok": True, "deactivated": False}


def _google_license(access_token: str):
    """(row, erro_http) a partir do e-mail verificado do token."""
    email, erro = google_email_from_token(access_token)
    if erro == "invalid_token":
        return None, (401, {"error": "invalid_token"})
    if erro or not email:
        return None, (502, {"error": "google_unavailable"})
    return _license_row_by_email(email), None


def restore_license(access_token: str, machine_hash: str) -> tuple[int, dict]:
    """Login Google: devolve a chave se livre/mesma maquina.

    Ativa em outra maquina: nao devolve a chave; o app oferece a
    transferencia com confirmacao explicita. Sem licenca para o
    e-mail, pro_lifetime=false sem revelar nada de outras contas.
    """
    row, erro = _google_license(access_token)
    if erro:
        return erro
    if not row:
        return 200, {"ok": True, "pro_lifetime": False}
    current = _activation(row[0])
    if current and current[0] != machine_hash:
        return 200, {
            "ok": True,
            "pro_lifetime": False,
            "active_elsewhere": True,
            "can_transfer": True,
        }
    _bind_machine(row[0], machine_hash)
    return 200, {
        "ok": True,
        "pro_lifetime": True,
        "email": row[1],
        "serial": row[0],
        "key": row[2],
    }


def transfer_license_google(access_token: str, machine_hash: str) -> tuple[int, dict]:
    """Transferencia confirmada pelo login Google do e-mail da compra."""
    row, erro = _google_license(access_token)
    if erro:
        return erro
    if not row:
        return 200, {"ok": True, "pro_lifetime": False}
    current = _activation(row[0])
    if current and current[0] != machine_hash:
        if not _do_transfer(row[0], current[0], machine_hash, "google"):
            return 429, {"error": "transfer_limit"}
    else:
        _bind_machine(row[0], machine_hash)
    return 200, {
        "ok": True,
        "pro_lifetime": True,
        "email": row[1],
        "serial": row[0],
        "key": row[2],
    }


def _code_hash(serial: int, code: str) -> str:
    return hashlib.sha256(f"ledisk-transfer:{serial}:{code}".encode()).hexdigest()


def request_transfer_code(key: str, machine_hash: str) -> tuple[int, dict]:
    """Codigo curto para o e-mail da compra (transferencia sem Google).

    Resposta generica; codigo nunca logado, guardado so como hash,
    validade curta, tentativas e pedidos limitados.
    """
    row = _license_row_by_key(key)
    if not row:
        return 401, {"error": "invalid_key"}
    current = _activation(row[0])
    if not current or current[0] == machine_hash:
        return 200, {"ok": True, "sent": False, "already_active_here": True}
    now = time.time()
    existing = db().execute(
        "SELECT requested_ts, requests FROM license_transfer_codes"
        " WHERE serial = ?",
        (row[0],),
    ).fetchone()
    requests = 1
    if existing and now - existing[0] < 3600:
        if existing[1] >= CODE_MAX_REQUESTS_PER_HOUR:
            return 429, {"error": "rate_limited"}
        requests = existing[1] + 1
    code = f"{secrets.randbelow(1_000_000):06d}"
    with _db_lock:
        db().execute(
            "INSERT INTO license_transfer_codes"
            " (serial, code_hash, expires_ts, attempts, requested_ts, requests)"
            " VALUES (?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(serial) DO UPDATE SET"
            " code_hash = excluded.code_hash,"
            " expires_ts = excluded.expires_ts,"
            " attempts = excluded.attempts,"
            " requested_ts = excluded.requested_ts,"
            " requests = excluded.requests",
            (row[0], _code_hash(row[0], code), now + CODE_TTL_SECONDS,
             CODE_MAX_ATTEMPTS, now, requests),
        )
        db().commit()
    if not send_transfer_code_email(row[1], code):
        return 502, {"error": "email_failed"}
    return 200, {"ok": True, "sent": True}


def confirm_transfer_code(key: str, machine_hash: str, code: str) -> tuple[int, dict]:
    row = _license_row_by_key(key)
    if not row:
        return 401, {"error": "invalid_key"}
    current = _activation(row[0])
    if not current or current[0] == machine_hash:
        _bind_machine(row[0], machine_hash)
        return 200, {"ok": True, "pro_lifetime": True, "email": row[1]}
    entry = db().execute(
        "SELECT code_hash, expires_ts, attempts FROM license_transfer_codes"
        " WHERE serial = ?",
        (row[0],),
    ).fetchone()
    if not entry or entry[1] < time.time() or entry[2] <= 0:
        return 400, {"error": "code_expired"}
    if not hmac.compare_digest(entry[0], _code_hash(row[0], code.strip())):
        with _db_lock:
            db().execute(
                "UPDATE license_transfer_codes SET attempts = attempts - 1"
                " WHERE serial = ?",
                (row[0],),
            )
            db().commit()
        return 400, {"error": "code_invalid"}
    if not _do_transfer(row[0], current[0], machine_hash, "email_code"):
        return 429, {"error": "transfer_limit"}
    with _db_lock:
        db().execute(
            "DELETE FROM license_transfer_codes WHERE serial = ?", (row[0],)
        )
        db().commit()
    return 200, {"ok": True, "pro_lifetime": True, "email": row[1]}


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

        if path in (
            "/license/restore", "/license/transfer",
            "/license/activate", "/license/check", "/license/deactivate",
            "/license/transfer-code/request",
            "/license/transfer-code/confirm",
        ):
            # Mesmo limite dos demais endpoints publicos, em balde
            # proprio para nao competir com feedback/funil.
            if not rate_limit_ok("license:" + self._client_ip()):
                self._send_json(429, {"error": "rate_limited"})
                return
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return
            if not isinstance(data, dict):
                self._send_json(400, {"error": "invalid_json"})
                return
            machine_hash = _valid_machine_hash(data.get("machine_hash"))
            if not machine_hash:
                self._send_json(400, {"error": "invalid_machine"})
                return
            if path in ("/license/restore", "/license/transfer"):
                token = data.get("access_token")
                if not isinstance(token, str) or not token.strip() or len(token) > 4096:
                    self._send_json(400, {"error": "invalid_token"})
                    return
                fn = restore_license if path == "/license/restore" else transfer_license_google
                status, payload = fn(token.strip(), machine_hash)
            else:
                key = data.get("key")
                if not isinstance(key, str) or not key.strip() or len(key) > 512:
                    self._send_json(400, {"error": "invalid_key"})
                    return
                key = key.strip()
                if path == "/license/activate":
                    status, payload = activate_license(key, machine_hash)
                elif path == "/license/check":
                    status, payload = check_license(key, machine_hash)
                elif path == "/license/deactivate":
                    status, payload = deactivate_license(key, machine_hash)
                elif path == "/license/transfer-code/request":
                    status, payload = request_transfer_code(key, machine_hash)
                else:
                    code = data.get("code")
                    if not isinstance(code, str) or not code.strip() or len(code) > 12:
                        self._send_json(400, {"error": "code_invalid"})
                        return
                    status, payload = confirm_transfer_code(key, machine_hash, code)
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
