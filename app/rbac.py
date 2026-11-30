"""Control de Acceso Basado en Roles (RBAC) y aislamiento Multi-Cliente para SOS Cloud Control Panel."""
import hashlib
import hmac
import json
import os
import secrets
from typing import Any, Dict, List, Optional, Set

from fastapi import HTTPException, Request

import audit
import storage

ROLE_SUPERADMIN = "superadmin"
ROLE_CLIENT_ADMIN = "client_admin"
ROLE_CLIENT_VIEWER = "client_viewer"
VALID_ROLES = {ROLE_SUPERADMIN, ROLE_CLIENT_ADMIN, ROLE_CLIENT_VIEWER}

DEFAULT_PERMISSIONS_BY_ROLE: Dict[str, Dict[str, bool]] = {
    ROLE_SUPERADMIN: {
        "can_download_backups": True,
        "can_manage_notifications": True,
        "can_generate_certificate": True,
    },
    ROLE_CLIENT_ADMIN: {
        "can_download_backups": True,
        "can_manage_notifications": True,
        "can_generate_certificate": True,
    },
    ROLE_CLIENT_VIEWER: {
        "can_download_backups": True,
        "can_manage_notifications": False,
        "can_generate_certificate": True,
    },
}


# --- Hashing seguro de contraseñas (scrypt nativo Python 3.11) ---

def hash_password(plain_password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.scrypt(
        plain_password.encode("utf-8"),
        salt=salt.encode("utf-8"),
        n=16384,
        r=8,
        p=1,
        dklen=32,
    )
    return f"scrypt$16384$8$1${salt}${dk.hex()}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    try:
        parts = str(stored_hash or "").split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        _, n_s, r_s, p_s, salt, expected_hex = parts
        dk = hashlib.scrypt(
            str(plain_password or "").encode("utf-8"),
            salt=salt.encode("utf-8"),
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=32,
        )
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def parse_permissions(role: str, raw_json: str = "{}") -> Dict[str, bool]:
    base = dict(DEFAULT_PERMISSIONS_BY_ROLE.get(role, DEFAULT_PERMISSIONS_BY_ROLE[ROLE_CLIENT_VIEWER]))
    if role == ROLE_SUPERADMIN:
        return {k: True for k in base}
    if raw_json:
        try:
            custom = json.loads(raw_json)
            if isinstance(custom, dict):
                for k in base:
                    if k in custom:
                        base[k] = bool(custom[k])
        except Exception:
            pass
    # client_viewer nunca puede gestionar notificaciones
    if role == ROLE_CLIENT_VIEWER:
        base["can_manage_notifications"] = False
    return base


# --- Contexto de usuario autenticado ---

def get_current_user(request: Request) -> Optional[Dict[str, Any]]:
    from main import is_authenticated

    if not is_authenticated(request):
        return None
    return getattr(request.state, "user", None)


def is_superadmin(request: Request) -> bool:
    u = getattr(request.state, "user", None)
    return bool(u and u.get("role") == ROLE_SUPERADMIN)


def require_auth(request: Request) -> Dict[str, Any]:
    u = get_current_user(request)
    if not u:
        raise HTTPException(status_code=401, detail="No autorizado")
    return u


def require_admin(request: Request) -> Dict[str, Any]:
    u = require_auth(request)
    if u.get("role") != ROLE_SUPERADMIN:
        audit.log_event(
            request,
            "rbac.denied",
            target=str(request.url.path),
            status="denied",
            detail=f"Rol '{u.get('role')}' intentó acceder a recurso exclusivo de superadmin",
        )
        raise HTTPException(status_code=403, detail="Acceso denegado: acción exclusiva de administrador.")
    return u


def require_permission(request: Request, perm_key: str) -> Dict[str, Any]:
    u = require_auth(request)
    if u.get("role") == ROLE_SUPERADMIN:
        return u
    perms = u.get("permissions") or {}
    if not perms.get(perm_key, False):
        audit.log_event(
            request,
            "rbac.denied",
            target=f"{perm_key}:{request.url.path}",
            status="denied",
            detail=f"Usuario '{u.get('username')}' sin permiso '{perm_key}'",
        )
        raise HTTPException(status_code=403, detail="No tienes permiso para realizar esta acción.")
    return u


def get_allowed_db_names(user: Dict[str, Any]) -> Optional[Set[str]]:
    """Retorna None si es superadmin (acceso total), o el conjunto de db_names vinculados al cliente."""
    if user.get("role") == ROLE_SUPERADMIN:
        return None
    cid = user.get("client_id")
    if not cid:
        return set()
    rows = storage.get_client_databases(int(cid))
    return {str(r["db_name"]) for r in rows if r.get("db_name")}


def require_db_access(request: Request, db_name: str, perm_key: Optional[str] = None) -> Dict[str, Any]:
    u = require_permission(request, perm_key) if perm_key else require_auth(request)
    allowed = get_allowed_db_names(u)
    if allowed is not None and db_name not in allowed:
        audit.log_event(
            request,
            "rbac.idor_denied",
            target=db_name,
            status="denied",
            detail=f"Usuario '{u.get('username')}' (cliente {u.get('client_id')}) intentó acceder a BD no asignada",
        )
        raise HTTPException(status_code=403, detail="Acceso denegado a esta base de datos.")
    return u


def verify_current_user_password(user: Dict[str, Any], supplied_password: str) -> bool:
    """Verifica la contraseña del usuario actual (sea el admin .env o un usuario SQLite)."""
    if user.get("is_env_admin"):
        env_pw = os.environ.get("PANEL_ADMIN_PASSWORD", "admin")
        return hmac.compare_digest(str(supplied_password or ""), env_pw)
    uid = user.get("id")
    if not uid:
        return False
    row = storage.get_panel_user_by_id(int(uid))
    if not row or not row.get("active"):
        return False
    return verify_password(supplied_password, row.get("password_hash", ""))
