"""Autenticación fuerte (2FA TOTP + códigos de respaldo), sesiones revocables, IPs de confianza y bitácora."""
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple

import pyotp
import qrcode
import qrcode.image.svg
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

import audit
import rbac
import scheduler
import storage

router = APIRouter()

PANEL_ADMIN_USER = os.environ.get("PANEL_ADMIN_USER", "admin")
PANEL_ADMIN_PASSWORD = os.environ.get("PANEL_ADMIN_PASSWORD", "admin")

SESSION_MAX_AGE = 86400 * 7
PREAUTH_MAX_AGE = 300  # 5 minutos para completar el paso 2FA

# Rate-limit en memoria para login y verificaciones sensibles
_login_attempts: Dict[str, Tuple[int, float]] = {}
MAX_LOGIN_ATTEMPTS = 6
LOGIN_LOCK_SECONDS = 300


def check_login_rate_limit(ip: str) -> Optional[int]:
    """Retorna segundos restantes de bloqueo si la IP excedió intentos, o None si puede intentar."""
    count, until = _login_attempts.get(ip, (0, 0.0))
    now = time.time()
    if until > now:
        return int(until - now)
    return None


def record_login_failure(ip: str) -> None:
    count, _ = _login_attempts.get(ip, (0, 0.0))
    count += 1
    if count >= MAX_LOGIN_ATTEMPTS:
        _login_attempts[ip] = (0, time.time() + LOGIN_LOCK_SECONDS)
    else:
        _login_attempts[ip] = (count, 0.0)


def clear_login_failures(ip: str) -> None:
    _login_attempts.pop(ip, None)


def public_session_id(sid: str) -> str:
    return hashlib.sha256(sid.encode("utf-8")).hexdigest()[:16]


def is_totp_enabled(user_id: Optional[int] = None) -> bool:
    if user_id is not None:
        u = storage.get_panel_user_by_id(int(user_id))
        return bool(u and u.get("totp_enabled") and u.get("totp_secret"))
    return storage.get_setting("totp_enabled", "0") == "1" and bool(storage.get_setting("totp_secret", ""))


def _hash_backup_code(raw_code: str) -> str:
    normalized = raw_code.strip().upper().replace("-", "").replace(" ", "")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def verify_2fa_code(code: str, user_id: Optional[int] = None) -> Tuple[bool, str]:
    """Verifica un código TOTP de 6 dígitos o un código de respaldo de emergencia.
    Soporta tanto el admin maestro (user_id=None) como cualquier usuario en panel_users.
    """
    if user_id is not None:
        u = storage.get_panel_user_by_id(int(user_id))
        if not u or not u.get("totp_enabled") or not u.get("totp_secret"):
            return False, ""
        secret = str(u["totp_secret"])
        raw_hashes = str(u.get("totp_backup_hashes") or "[]")
    else:
        secret = storage.get_setting("totp_secret", "")
        if not secret:
            return False, ""
        raw_hashes = storage.get_setting("totp_backup_hashes", "[]")

    cleaned = (code or "").strip().replace(" ", "").replace("-", "")
    if not cleaned:
        return False, ""

    if cleaned.isdigit() and len(cleaned) == 6:
        totp = pyotp.TOTP(secret)
        if totp.verify(cleaned, valid_window=1):
            return True, "totp"

    # Verificar contra códigos de respaldo de un solo uso
    try:
        hashes: List[str] = json.loads(raw_hashes)
    except Exception:
        hashes = []

    candidate_hash = _hash_backup_code(cleaned)
    matched_idx = None
    for idx, h in enumerate(hashes):
        if hmac.compare_digest(h, candidate_hash):
            matched_idx = idx
            break

    if matched_idx is not None:
        hashes.pop(matched_idx)
        new_hashes_json = json.dumps(hashes)
        if user_id is not None:
            storage.update_panel_user_totp(int(user_id), True, secret, new_hashes_json)
        else:
            storage.set_setting("totp_backup_hashes", new_hashes_json)
        return True, "backup"

    return False, ""


def create_preauth_token(
    serializer: URLSafeTimedSerializer,
    username: str,
    ip: str,
    user_id: Optional[int] = None,
    role: str = rbac.ROLE_SUPERADMIN,
    client_id: Optional[int] = None,
) -> str:
    return serializer.dumps({
        "purpose": "2fa_preauth",
        "user": username,
        "uid": user_id,
        "role": role,
        "cid": client_id,
        "ip": ip,
        "nonce": secrets.token_hex(8),
    })


def verify_preauth_token_payload(serializer: URLSafeTimedSerializer, token: str, ip: str) -> Optional[Dict[str, object]]:
    try:
        data = serializer.loads(token, max_age=PREAUTH_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None
    if data.get("purpose") != "2fa_preauth":
        return None
    if data.get("ip") != ip:
        return None
    if not data.get("user"):
        return None
    return data


def verify_preauth_token(serializer: URLSafeTimedSerializer, token: str, ip: str) -> Optional[str]:
    data = verify_preauth_token_payload(serializer, token, ip)
    return str(data["user"]) if data else None


def authenticate_credentials(username: str, password: str) -> Optional[Dict[str, object]]:
    """Valida credenciales contra el admin maestro (.env) o usuarios de panel_users (SQLite)."""
    clean_user = (username or "").strip()
    if not clean_user or not password:
        return None

    # 1. Admin maestro de .env
    if hmac.compare_digest(clean_user, PANEL_ADMIN_USER) and hmac.compare_digest(password, PANEL_ADMIN_PASSWORD):
        return {
            "id": None,
            "username": PANEL_ADMIN_USER,
            "display_name": "Administrador Principal",
            "email": "",
            "role": rbac.ROLE_SUPERADMIN,
            "client_id": None,
            "client_name": "",
            "permissions": rbac.parse_permissions(rbac.ROLE_SUPERADMIN),
            "is_env_admin": True,
            "totp_enabled": is_totp_enabled(None),
        }

    # 2. Usuarios multi-perfil en SQLite
    row = storage.get_panel_user_by_username(clean_user)
    if not row or not row.get("active"):
        return None
    if not rbac.verify_password(password, row.get("password_hash", "")):
        return None

    role = row.get("role") or rbac.ROLE_CLIENT_VIEWER
    cid = row.get("client_id")
    client_name = ""
    if role != rbac.ROLE_SUPERADMIN:
        if not cid:
            return None
        cl = storage.get_client(int(cid))
        if not cl or not cl.get("active"):
            return None
        client_name = cl["name"]

    storage.touch_panel_user_login(int(row["id"]))
    return {
        "id": int(row["id"]),
        "username": row["username"],
        "display_name": row.get("display_name") or row["username"],
        "email": row.get("email") or "",
        "role": role,
        "client_id": int(cid) if cid is not None else None,
        "client_name": client_name,
        "permissions": rbac.parse_permissions(role, row.get("permissions_json") or "{}"),
        "is_env_admin": False,
        "totp_enabled": bool(row.get("totp_enabled") and row.get("totp_secret")),
    }


def issue_session_cookie_token(
    serializer: URLSafeTimedSerializer,
    request: Request,
    username: str,
    user_id: Optional[int] = None,
    role: str = rbac.ROLE_SUPERADMIN,
    client_id: Optional[int] = None,
) -> Tuple[str, str]:
    sid = secrets.token_urlsafe(24)
    ip = audit.get_client_ip(request)
    ua = request.headers.get("user-agent", "Unknown")
    storage.create_session(
        sid=sid,
        username=username,
        ip=ip,
        user_agent=ua,
        user_id=user_id,
        role=role,
        client_id=client_id,
    )
    token = serializer.dumps({
        "user": username,
        "uid": user_id,
        "role": role,
        "cid": client_id,
        "sid": sid,
        "ts": int(time.time()),
    })
    return token, sid


def _build_session_user_context(user: str, user_id: Optional[int]) -> Optional[Dict[str, object]]:
    if user_id is None and user == PANEL_ADMIN_USER:
        return {
            "id": None,
            "username": PANEL_ADMIN_USER,
            "display_name": "Administrador Principal",
            "email": "",
            "role": rbac.ROLE_SUPERADMIN,
            "client_id": None,
            "client_name": "",
            "permissions": rbac.parse_permissions(rbac.ROLE_SUPERADMIN),
            "is_env_admin": True,
            "totp_enabled": is_totp_enabled(None),
        }
    if user_id is None:
        return None
    row = storage.get_panel_user_by_id(int(user_id))
    if not row or not row.get("active"):
        return None
    role = row.get("role") or rbac.ROLE_CLIENT_VIEWER
    cid = row.get("client_id")
    client_name = ""
    if role != rbac.ROLE_SUPERADMIN:
        if not cid:
            return None
        cl = storage.get_client(int(cid))
        if not cl or not cl.get("active"):
            return None
        client_name = cl["name"]
    return {
        "id": int(row["id"]),
        "username": row["username"],
        "display_name": row.get("display_name") or row["username"],
        "email": row.get("email") or "",
        "role": role,
        "client_id": int(cid) if cid is not None else None,
        "client_name": client_name,
        "permissions": rbac.parse_permissions(role, row.get("permissions_json") or "{}"),
        "is_env_admin": False,
        "totp_enabled": bool(row.get("totp_enabled") and row.get("totp_secret")),
    }


def verify_session_request(request: Request, serializer: URLSafeTimedSerializer, cookie_name: str) -> bool:
    cached_user = getattr(request.state, "user", None)
    if cached_user is not None:
        return True

    token = request.cookies.get(cookie_name)
    if not token:
        return False
    try:
        data = serializer.loads(token, max_age=SESSION_MAX_AGE)
    except BadSignature:
        return False

    user = str(data.get("user") or "")
    sid = data.get("sid")
    if sid:
        sess = storage.get_valid_session(sid, max_age_seconds=SESSION_MAX_AGE)
        if not sess:
            return False
        ctx = _build_session_user_context(sess["username"], sess.get("user_id"))
        if not ctx:
            return False
        request.state.user = ctx
        request.state.username = ctx["username"]
        request.state.sid = sid
        return True

    # Compatibilidad transparente con sesiones previas a Fase 1 (solo admin maestro):
    if user != PANEL_ADMIN_USER:
        return False
    legacy_sid = "legacy_" + hashlib.sha256(token.encode("utf-8")).hexdigest()[:24]
    sess = storage.get_valid_session(legacy_sid, max_age_seconds=SESSION_MAX_AGE)
    if sess is None:
        with storage.get_conn() as conn:
            row = conn.execute("SELECT revoked FROM sessions WHERE sid = ?", (legacy_sid,)).fetchone()
            if row and row["revoked"] != 0:
                return False
            if not row:
                storage.create_session(
                    sid=legacy_sid,
                    username=user,
                    ip=audit.get_client_ip(request),
                    user_agent=request.headers.get("user-agent", "Sesión previa"),
                )
    ctx = _build_session_user_context(user, None)
    if not ctx:
        return False
    request.state.user = ctx
    request.state.username = user
    request.state.sid = legacy_sid
    return True


def _require_auth(request: Request) -> None:
    rbac.require_admin(request)


def _generate_qr_svg(uri: str) -> str:
    qr = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=6, border=2)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    svg_text = buf.getvalue().decode("utf-8")
    # Remover declaración XML si existe para incrustar limpio en HTML
    if svg_text.startswith("<?xml"):
        svg_text = svg_text.split("?>", 1)[-1].strip()
    return svg_text


def _summarize_ua(ua: str) -> str:
    u = ua or "Desconocido"
    browser = "Navegador"
    for b in ("Edg/", "Chrome/", "Firefox/", "Safari/", "curl/", "python"):
        if b.lower() in u.lower():
            browser = b.rstrip("/").replace("Edg", "Edge").capitalize()
            break
    os_name = ""
    for o, label in (("Windows", "Windows"), ("Macintosh", "macOS"), ("Android", "Android"), ("iPhone", "iOS"), ("Linux", "Linux")):
        if o.lower() in u.lower():
            os_name = label
            break
    return f"{browser} • {os_name}" if os_name else u[:55]


def _host_exec(cmd: List[str], timeout: int = 10) -> Tuple[int, str, str]:
    full = ["nsenter", "-t", "1", "-m", "-u", "-n", "-i", "--"] + cmd
    try:
        res = subprocess.run(full, capture_output=True, timeout=timeout, check=False)
        return (
            res.returncode,
            (res.stdout or b"").decode("utf-8", errors="replace").strip(),
            (res.stderr or b"").decode("utf-8", errors="replace").strip(),
        )
    except Exception as exc:
        return 1, "", str(exc)


def list_active_ssh_sessions() -> List[Dict[str, Any]]:
    """Lista las sesiones SSH autenticadas activas en el servidor (PTY y no-PTY/SFTP) con su IP y PID."""
    who_by_tty: Dict[str, Dict[str, str]] = {}
    rc_w, out_w, _ = _host_exec(["/usr/bin/who", "-u"])
    if rc_w == 0 and out_w:
        for ln in out_w.splitlines():
            parts = ln.split()
            if len(parts) < 5:
                continue
            tty = parts[1].strip()
            ip_m = re.search(r"\(([^)]+)\)", ln)
            ip_val = ip_m.group(1).strip() if ip_m else ""
            # Formato típico: ubuntu pts/0 2026-12-02 15:10 . 12345 (181.x.x.x)
            idle = parts[4] if len(parts) >= 6 else ""
            who_by_tty[tty] = {"ip": ip_val, "idle": idle}

    ss_ip_by_pid: Dict[int, str] = {}
    rc_ss, out_ss, _ = _host_exec(["/usr/sbin/ss", "-tnp", "sport", "=", ":22"])
    if rc_ss != 0:
        rc_ss, out_ss, _ = _host_exec(["/bin/ss", "-tnp", "sport", "=", ":22"])
    if rc_ss == 0 and out_ss:
        for ln in out_ss.splitlines():
            if "ESTAB" not in ln:
                continue
            cols = ln.split()
            if len(cols) < 5:
                continue
            peer = cols[4]
            peer_ip = peer.rsplit(":", 1)[0].strip("[]")
            if peer_ip.startswith("::ffff:"):
                peer_ip = peer_ip[7:]
            for pm in re.findall(r"pid=(\d+)", ln):
                ss_ip_by_pid[int(pm)] = peer_ip

    rc_ps, out_ps, _ = _host_exec(["/bin/ps", "-eo", "pid=,ppid=,user=,lstart=,args="])
    if rc_ps != 0 or not out_ps:
        return []

    priv_parents: Dict[int, str] = {}
    sessions: List[Dict[str, Any]] = []
    # ps lstart tiene 5 tokens: Day Mon DD HH:MM:SS YYYY
    line_re = re.compile(r"^\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+\s+\S+\s+\d+\s+\d+:\d+:\d+\s+\d{4})\s+(.*)$")
    raw_rows = []
    for ln in out_ps.splitlines():
        m = line_re.match(ln)
        if not m:
            continue
        pid = int(m.group(1))
        ppid = int(m.group(2))
        user = m.group(3)
        lstart = m.group(4)
        args = m.group(5).strip()
        raw_rows.append((pid, ppid, user, lstart, args))
        if args.startswith("sshd:") and "[priv]" in args:
            priv_parents[pid] = args

    for pid, ppid, user, lstart, args in raw_rows:
        # Solo sesiones autenticadas reales: "sshd: usuario@pts/0", "sshd: usuario@notty", "sshd: usuario@internal-sftp"
        if not args.startswith("sshd:"):
            continue
        if "/usr/sbin/sshd" in args or " -D" in args or "[priv]" in args or "[net]" in args or "[accepted]" in args:
            continue
        m_sess = re.match(r"^sshd:\s+([^@\s]+)@(\S+)", args)
        if not m_sess:
            continue
        ssh_user = m_sess.group(1)
        tty = m_sess.group(2)
        who_info = who_by_tty.get(tty) or {}
        ip_val = ss_ip_by_pid.get(ppid) or ss_ip_by_pid.get(pid) or who_info.get("ip") or "desconocida"
        sessions.append({
            "pid": pid,
            "ppid": ppid if ppid in priv_parents else 0,
            "user": ssh_user,
            "tty": tty,
            "ip": ip_val,
            "started_at": lstart,
            "idle": who_info.get("idle", ""),
            "label": f"{ssh_user}@{tty}",
        })

    return sorted(sessions, key=lambda x: x["pid"], reverse=True)


def kill_ssh_session(pid: int) -> Tuple[bool, str, Dict[str, Any]]:
    """Termina de forma segura una sesión SSH autenticada por PID sin afectar al demonio sshd principal."""
    if not isinstance(pid, int) or pid <= 1:
        return False, "PID inválido.", {}

    active = list_active_ssh_sessions()
    target = next((s for s in active if s["pid"] == pid), None)
    if not target:
        return False, f"No se encontró una sesión SSH activa con PID {pid} (o ya fue cerrada).", {}

    pids_to_kill = [str(target["pid"])]
    if target.get("ppid") and target["ppid"] > 1:
        pids_to_kill.append(str(target["ppid"]))

    _host_exec(["/bin/kill", "-TERM"] + pids_to_kill)
    time.sleep(0.4)
    # Si sigue vivo el proceso de sesión, forzar SIGKILL
    rc_alive, _, _ = _host_exec(["/bin/kill", "-0", str(target["pid"])])
    if rc_alive == 0:
        _host_exec(["/bin/kill", "-KILL"] + pids_to_kill)

    return (
        True,
        f"Sesión SSH '{target['user']}@{target['tty']}' (IP {target['ip']} • PID {target['pid']}) terminada.",
        target,
    )


# --- Endpoints API ---

@router.get("/api/security/overview")
def security_overview(request: Request):
    _require_auth(request)
    current_sid = getattr(request.state, "sid", "")
    totp_on = is_totp_enabled()

    try:
        backup_remaining = len(json.loads(storage.get_setting("totp_backup_hashes", "[]") or "[]"))
    except Exception:
        backup_remaining = 0

    raw_sessions = storage.list_active_sessions(max_age_seconds=SESSION_MAX_AGE)
    sessions_out = []
    for s in raw_sessions:
        sessions_out.append({
            "session_id": public_session_id(s["sid"]),
            "username": s["username"],
            "ip": s["ip"],
            "device": _summarize_ua(s["user_agent"]),
            "user_agent": s["user_agent"],
            "created_at": s["created_at"],
            "last_seen": s["last_seen"],
            "is_current": s["sid"] == current_sid,
        })

    summary_24h = storage.count_audit_summary_24h()
    trusted = storage.list_trusted_ips()
    ssh_sessions = list_active_ssh_sessions()

    return JSONResponse({
        "ok": True,
        "client_ip": audit.get_client_ip(request),
        "totp_enabled": totp_on,
        "backup_codes_remaining": backup_remaining if totp_on else 0,
        "active_sessions": sessions_out,
        "ssh_sessions": ssh_sessions,
        "trusted_ips": trusted,
        "audit_summary": summary_24h,
        "scheduler": scheduler.get_scheduler_status(),
    })


@router.post("/api/security/2fa/setup")
def setup_2fa(request: Request):
    _require_auth(request)
    secret = pyotp.random_base32()
    storage.set_setting("totp_pending_secret", secret)
    import branding as _branding
    issuer = f"{_branding.get_brand_config()['short_name']} Cloud Panel"
    uri = pyotp.totp.TOTP(secret).provisioning_uri(name=PANEL_ADMIN_USER, issuer_name=issuer)
    qr_svg = _generate_qr_svg(uri)
    return JSONResponse({
        "ok": True,
        "secret": secret,
        "qr_svg": qr_svg,
        "account": PANEL_ADMIN_USER,
        "issuer": issuer,
    })


@router.post("/api/security/2fa/enable")
async def enable_2fa(request: Request):
    _require_auth(request)
    data = await request.json()
    supplied_pw = str(data.get("admin_password") or "")
    code = str(data.get("code") or "").strip().replace(" ", "")

    ip = audit.get_client_ip(request)
    wait_s = check_login_rate_limit(ip)
    if wait_s:
        raise HTTPException(status_code=429, detail=f"Demasiados intentos. Espere {wait_s} s.")

    if not hmac.compare_digest(supplied_pw, PANEL_ADMIN_PASSWORD):
        record_login_failure(ip)
        audit.log_event(request, "security.2fa_enable", target="totp", status="denied", detail="Clave maestra incorrecta")
        return JSONResponse({"ok": False, "message": "Clave maestra del panel incorrecta."}, status_code=403)

    pending_secret = storage.get_setting("totp_pending_secret", "")
    if not pending_secret:
        return JSONResponse({"ok": False, "message": "Inicie primero la generación del código QR."}, status_code=400)

    if not (code.isdigit() and len(code) == 6 and pyotp.TOTP(pending_secret).verify(code, valid_window=1)):
        record_login_failure(ip)
        audit.log_event(request, "security.2fa_enable", target="totp", status="failed", detail="Código TOTP inválido")
        return JSONResponse({"ok": False, "message": "Código de 6 dígitos inválido. Verifique la hora de su teléfono."}, status_code=400)

    clear_login_failures(ip)
    backup_codes = [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(6)]
    backup_hashes = [_hash_backup_code(c) for c in backup_codes]

    storage.set_setting("totp_secret", pending_secret)
    storage.set_setting("totp_enabled", "1")
    storage.set_setting("totp_backup_hashes", json.dumps(backup_hashes))
    storage.delete_setting("totp_pending_secret")

    audit.log_event(request, "security.2fa_enabled", target="totp", status="ok", detail="2FA TOTP activado con 6 códigos de respaldo")
    return JSONResponse({
        "ok": True,
        "message": "Autenticación 2FA activada correctamente.",
        "backup_codes": backup_codes,
    })


@router.post("/api/security/2fa/disable")
async def disable_2fa(request: Request):
    _require_auth(request)
    data = await request.json()
    supplied_pw = str(data.get("admin_password") or "")
    code = str(data.get("code") or "")

    ip = audit.get_client_ip(request)
    wait_s = check_login_rate_limit(ip)
    if wait_s:
        raise HTTPException(status_code=429, detail=f"Demasiados intentos. Espere {wait_s} s.")

    if not hmac.compare_digest(supplied_pw, PANEL_ADMIN_PASSWORD):
        record_login_failure(ip)
        audit.log_event(request, "security.2fa_disable", target="totp", status="denied", detail="Clave maestra incorrecta")
        return JSONResponse({"ok": False, "message": "Clave maestra incorrecta."}, status_code=403)

    ok_code, _ = verify_2fa_code(code)
    if not ok_code:
        record_login_failure(ip)
        audit.log_event(request, "security.2fa_disable", target="totp", status="failed", detail="Código 2FA inválido")
        return JSONResponse({"ok": False, "message": "Código 2FA o de respaldo inválido."}, status_code=403)

    clear_login_failures(ip)
    storage.set_setting("totp_enabled", "0")
    storage.delete_setting("totp_secret")
    storage.delete_setting("totp_pending_secret")
    storage.delete_setting("totp_backup_hashes")

    audit.log_event(request, "security.2fa_disabled", target="totp", status="ok", detail="2FA TOTP desactivado")
    return JSONResponse({"ok": True, "message": "Autenticación 2FA desactivada."})


@router.post("/api/security/sessions/revoke")
async def revoke_single_session(request: Request):
    _require_auth(request)
    data = await request.json()
    target_pub_id = str(data.get("session_id") or "").strip()
    if not target_pub_id:
        return JSONResponse({"ok": False, "message": "ID de sesión requerido."}, status_code=400)

    active = storage.list_active_sessions(max_age_seconds=SESSION_MAX_AGE)
    matched_sid = None
    matched_ip = ""
    for s in active:
        if public_session_id(s["sid"]) == target_pub_id:
            matched_sid = s["sid"]
            matched_ip = s["ip"]
            break

    if not matched_sid:
        return JSONResponse({"ok": False, "message": "Sesión no encontrada o ya expirada."}, status_code=404)

    storage.revoke_session(matched_sid)
    audit.log_event(request, "security.session_revoked", target=target_pub_id, status="ok", detail=f"IP sesión: {matched_ip}")
    return JSONResponse({"ok": True, "message": "Sesión revocada inmediatamente."})


@router.post("/api/security/sessions/revoke-others")
def revoke_other_sessions_endpoint(request: Request):
    _require_auth(request)
    current_sid = getattr(request.state, "sid", "")
    count = storage.revoke_other_sessions(current_sid)
    audit.log_event(request, "security.sessions_revoked_others", target="sessions", status="ok", detail=f"{count} sesiones cerradas")
    return JSONResponse({"ok": True, "revoked_count": count, "message": f"Se cerraron {count} sesiones adicionales."})


@router.post("/api/security/ssh-sessions/kill")
async def kill_ssh_session_endpoint(request: Request):
    _require_auth(request)
    data = await request.json()
    try:
        pid = int(data.get("pid") or 0)
    except Exception:
        pid = 0
    ok, msg, info = kill_ssh_session(pid)
    target_str = f"{info.get('user', 'ssh')}@{info.get('tty', '?')}" if info else f"pid:{pid}"
    audit.log_event(
        request,
        "security.ssh_session_killed",
        target=target_str,
        status="ok" if ok else "failed",
        detail=f"PID={pid} • IP={info.get('ip', '--')} • {msg}" if info else msg,
    )
    return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)


@router.post("/api/security/trusted-ips")
async def add_trusted_ip_endpoint(request: Request):
    _require_auth(request)
    data = await request.json()
    raw_ip = str(data.get("ip") or "").strip()
    note = str(data.get("note") or "").strip()

    try:
        if "/" in raw_ip:
            normalized = str(ipaddress.ip_network(raw_ip, strict=False))
        else:
            normalized = str(ipaddress.ip_address(raw_ip))
    except ValueError:
        return JSONResponse({"ok": False, "message": "Dirección IP o rango CIDR inválido (ej. 190.24.10.5 o 192.168.1.0/24)."}, status_code=400)

    user = getattr(request.state, "username", PANEL_ADMIN_USER)
    storage.add_trusted_ip(normalized, note=note, created_by=user)
    audit.log_event(request, "security.trusted_ip_added", target=normalized, status="ok", detail=note)
    return JSONResponse({"ok": True, "ip": normalized, "message": f"IP de confianza '{normalized}' registrada."})


@router.delete("/api/security/trusted-ips")
async def remove_trusted_ip_endpoint(request: Request):
    _require_auth(request)
    data = await request.json()
    raw_ip = str(data.get("ip") or "").strip()
    if not raw_ip:
        return JSONResponse({"ok": False, "message": "IP requerida."}, status_code=400)

    removed = storage.remove_trusted_ip(raw_ip)
    if not removed:
        return JSONResponse({"ok": False, "message": "La IP no estaba en la lista."}, status_code=404)

    audit.log_event(request, "security.trusted_ip_removed", target=raw_ip, status="ok")
    return JSONResponse({"ok": True, "message": f"IP '{raw_ip}' eliminada de la lista de confianza."})


@router.get("/api/security/audit-logs")
def get_audit_logs_endpoint(
    request: Request,
    limit: int = 150,
    action: str = "",
    status: str = "",
    q: str = "",
    export: str = "",
):
    _require_auth(request)
    logs = storage.query_audit_logs(
        limit=500 if export == "csv" else limit,
        action_filter=action.strip(),
        status_filter=status.strip(),
        search=q.strip(),
    )

    if export == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ID", "Fecha_UTC", "Usuario", "IP", "Accion", "Objetivo", "Estado", "Detalle"])
        for row in logs:
            iso_dt = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(row["ts"]))
            writer.writerow([row["id"], iso_dt, row["username"], row["ip"], row["action"], row["target"], row["status"], row["detail"]])
        audit.log_event(request, "security.audit_export", target="csv", status="ok", detail=f"{len(logs)} registros exportados")
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="sos_audit_log_{int(time.time())}.csv"'},
        )

    return JSONResponse({"ok": True, "logs": logs})
