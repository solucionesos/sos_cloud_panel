"""Rutas API para Administración de Clientes, Perfiles Multi-Usuario y Portal de Cliente."""
import hmac
import json
import os
import re
import secrets
from typing import Any, Dict, List

import pyotp
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

import audit
import backup_manager
import discovery
import notifications
import rbac
import scheduler
import security_auth
import storage

router = APIRouter()

PANEL_ADMIN_PASSWORD = os.environ.get("PANEL_ADMIN_PASSWORD", "admin")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-@]{3,60}$")


def _verify_master_key(request: Request, supplied_pw: str, action_name: str) -> None:
    ip = audit.get_client_ip(request)
    wait_s = security_auth.check_login_rate_limit(ip)
    if wait_s:
        raise HTTPException(status_code=429, detail=f"Demasiados intentos. Espere {wait_s} s.")
    if not hmac.compare_digest(str(supplied_pw or ""), PANEL_ADMIN_PASSWORD):
        security_auth.record_login_failure(ip)
        audit.log_event(request, action_name, target="clients", status="denied", detail="Clave maestra incorrecta")
        raise HTTPException(status_code=403, detail="Clave maestra del panel incorrecta.")
    security_auth.clear_login_failures(ip)


# =====================================================================
# 1. ADMINISTRACIÓN DE CLIENTES Y PERFILES (SOLO SUPERADMIN)
# =====================================================================

@router.get("/api/admin/clients")
def admin_list_clients(request: Request):
    rbac.require_admin(request)
    clients = storage.list_clients()
    for c in clients:
        for u in c.get("users", []):
            u["permissions"] = rbac.parse_permissions(u.get("role", rbac.ROLE_CLIENT_VIEWER), u.get("permissions_json") or "{}")

    nginx_map = discovery.parse_nginx_domain_mapping()
    discovered_dbs = [
        {
            "name": d["name"],
            "pg_container": d.get("pg_container") or "",
            "company_name": d.get("company_name") or "",
            "base_url": d.get("base_url") or "",
            "version": d.get("version") or "",
            "size_pretty": d.get("size_pretty") or "",
        }
        for d in discovery.discover_odoo_databases(nginx_map.get("db_to_domain", {}))
        if d.get("name") and not str(d["name"]).startswith("Error") and not str(d["name"]).lower().startswith("tmp_")
    ]

    all_users = storage.list_panel_users()
    for u in all_users:
        u["permissions"] = rbac.parse_permissions(u.get("role", rbac.ROLE_CLIENT_VIEWER), u.get("permissions_json") or "{}")

    return JSONResponse({
        "ok": True,
        "clients": clients,
        "users": all_users,
        "available_databases": discovered_dbs,
        "rclone_remotes": backup_manager.list_rclone_remotes(),
    })


@router.post("/api/admin/clients")
async def admin_create_client(request: Request):
    rbac.require_admin(request)
    data = await request.json()
    name = str(data.get("name") or "").strip()
    if len(name) < 2:
        return JSONResponse({"ok": False, "message": "Ingrese un nombre válido para el cliente."}, status_code=400)

    cid = storage.create_client(
        name=name,
        nit=str(data.get("nit") or ""),
        contact_email=str(data.get("contact_email") or ""),
        notes=str(data.get("notes") or ""),
        active=bool(data.get("active", True)),
    )
    dbs = data.get("databases")
    if isinstance(dbs, list):
        storage.set_client_databases(cid, dbs)

    audit.log_event(request, "client.created", target=f"{name} (#{cid})", status="ok", detail=f"BDs={len(dbs or [])}")
    return JSONResponse({"ok": True, "client_id": cid, "message": f"Cliente '{name}' creado correctamente."})


@router.put("/api/admin/clients/{client_id}")
async def admin_update_client(request: Request, client_id: int):
    rbac.require_admin(request)
    existing = storage.get_client(client_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Cliente no encontrado.")
    data = await request.json()
    name = str(data.get("name") or existing["name"]).strip()
    if len(name) < 2:
        return JSONResponse({"ok": False, "message": "El nombre del cliente es obligatorio."}, status_code=400)

    active = bool(data.get("active", True))
    storage.update_client(
        client_id=client_id,
        name=name,
        nit=str(data.get("nit", existing.get("nit") or "")),
        contact_email=str(data.get("contact_email", existing.get("contact_email") or "")),
        notes=str(data.get("notes", existing.get("notes") or "")),
        active=active,
    )
    dbs = data.get("databases")
    if isinstance(dbs, list):
        storage.set_client_databases(client_id, dbs)
    if not active:
        with storage.get_conn() as conn:
            conn.execute("UPDATE sessions SET revoked = 1 WHERE client_id = ?", (int(client_id),))
    scheduler.sync_backup_schedule_job()

    audit.log_event(request, "client.updated", target=f"{name} (#{client_id})", status="ok", detail=f"Activo={active} • BDs={len(dbs) if isinstance(dbs, list) else 'sin cambio'}")
    return JSONResponse({"ok": True, "message": f"Cliente '{name}' actualizado correctamente."})


@router.delete("/api/admin/clients/{client_id}")
async def admin_delete_client(request: Request, client_id: int):
    rbac.require_admin(request)
    data = await request.json()
    _verify_master_key(request, data.get("admin_password", ""), "client.deleted")
    existing = storage.get_client(client_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Cliente no encontrado.")

    storage.delete_client(client_id)
    scheduler.sync_backup_schedule_job()
    audit.log_event(request, "client.deleted", target=f"{existing['name']} (#{client_id})", status="ok")
    return JSONResponse({"ok": True, "message": f"Cliente '{existing['name']}' eliminado."})


@router.get("/api/admin/clients/{client_id}/backup-policy")
def admin_get_client_backup_policy(request: Request, client_id: int):
    rbac.require_admin(request)
    cl = storage.get_client(client_id)
    if not cl:
        raise HTTPException(status_code=404, detail="Cliente no encontrado.")
    pol = backup_manager.get_client_backup_policy(client_id, mask_secrets=True)
    return JSONResponse({"ok": True, "client": {"id": cl["id"], "name": cl["name"]}, "policy": pol})


@router.post("/api/admin/clients/{client_id}/backup-policy")
async def admin_save_client_backup_policy(request: Request, client_id: int):
    rbac.require_admin(request)
    cl = storage.get_client(client_id)
    if not cl:
        raise HTTPException(status_code=404, detail="Cliente no encontrado.")
    data = await request.json()
    _verify_master_key(request, data.get("admin_password", ""), "client.backup_policy")

    use_custom = bool(data.get("use_custom", False))
    pol_in = data.get("policy") if isinstance(data.get("policy"), dict) else data
    try:
        saved = backup_manager.save_client_backup_policy(client_id, use_custom, pol_in)
    except ValueError as ve:
        return JSONResponse({"ok": False, "message": str(ve)}, status_code=400)

    scheduler.sync_backup_schedule_job()
    dests = [d for d in ("local", "rclone", "s3") if saved.get(f"{d}_enabled")]
    audit.log_event(
        request,
        "client.backup_policy_saved",
        target=f"{cl['name']} (#{client_id})",
        status="ok",
        detail=f"Personalizada={use_custom} • Destinos={','.join(dests) or 'ninguno'}",
    )
    return JSONResponse({"ok": True, "policy": saved, "message": f"Política de respaldos de '{cl['name']}' guardada."})


@router.post("/api/admin/clients/{client_id}/backup-run")
def admin_run_client_backup_now(request: Request, client_id: int):
    rbac.require_admin(request)
    cl = storage.get_client(client_id)
    if not cl:
        raise HTTPException(status_code=404, detail="Cliente no encontrado.")
    db_rows = cl.get("databases") or []
    if not db_rows:
        return JSONResponse({"ok": False, "message": "Este cliente no tiene bases de datos vinculadas."}, status_code=400)
    targets = [(str(r["db_name"]), str(r.get("pg_container") or "")) for r in db_rows]
    started = backup_manager.trigger_async_backup(targets=targets, trigger_type=f"client:{client_id}")
    if not started:
        return JSONResponse({"ok": False, "message": "Ya hay un respaldo en curso en segundo plano."}, status_code=409)
    audit.log_event(request, "client.backup_triggered", target=cl["name"], status="ok", detail=f"{len(targets)} BD(s)")
    return JSONResponse({"ok": True, "message": f"Respaldo iniciado para {len(targets)} base(s) de '{cl['name']}'."})


@router.post("/api/admin/users")
async def admin_create_user(request: Request):
    rbac.require_admin(request)
    data = await request.json()
    username = str(data.get("username") or "").strip()
    password = str(data.get("password") or "")
    role = str(data.get("role") or rbac.ROLE_CLIENT_ADMIN).strip()
    client_id = data.get("client_id")
    display_name = str(data.get("display_name") or "").strip()
    email = str(data.get("email") or "").strip()
    active = bool(data.get("active", True))

    if not USERNAME_RE.match(username):
        return JSONResponse({"ok": False, "message": "Usuario inválido (3–60 caracteres alfanuméricos, . _ - @)."}, status_code=400)
    if username.lower() == security_auth.PANEL_ADMIN_USER.lower():
        return JSONResponse({"ok": False, "message": "Ese nombre de usuario está reservado para el administrador principal."}, status_code=400)
    if len(password) < 8:
        return JSONResponse({"ok": False, "message": "La contraseña debe tener al menos 8 caracteres."}, status_code=400)
    if role not in rbac.VALID_ROLES:
        return JSONResponse({"ok": False, "message": "Perfil/rol inválido."}, status_code=400)

    if role != rbac.ROLE_SUPERADMIN:
        if not client_id or not storage.get_client(int(client_id)):
            return JSONResponse({"ok": False, "message": "Seleccione un cliente válido para este usuario."}, status_code=400)
        client_id = int(client_id)
    else:
        client_id = None

    if storage.get_panel_user_by_username(username):
        return JSONResponse({"ok": False, "message": f"El usuario '{username}' ya existe."}, status_code=409)

    perms_in = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    perms_clean = rbac.parse_permissions(role, json.dumps(perms_in))

    uid = storage.create_panel_user(
        username=username,
        password_hash=rbac.hash_password(password),
        role=role,
        client_id=client_id,
        display_name=display_name or username,
        email=email,
        permissions_json=json.dumps(perms_clean),
        active=active,
    )
    audit.log_event(request, "user.created", target=username, status="ok", detail=f"Rol={role} • Cliente={client_id}")
    return JSONResponse({"ok": True, "user_id": uid, "message": f"Usuario '{username}' creado correctamente."})


@router.put("/api/admin/users/{user_id}")
async def admin_update_user(request: Request, user_id: int):
    rbac.require_admin(request)
    existing = storage.get_panel_user_by_id(user_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Usuario no encontrado.")
    data = await request.json()

    role = str(data.get("role") or existing["role"]).strip()
    if role not in rbac.VALID_ROLES:
        return JSONResponse({"ok": False, "message": "Perfil/rol inválido."}, status_code=400)

    client_id = data.get("client_id", existing.get("client_id"))
    if role != rbac.ROLE_SUPERADMIN:
        if not client_id or not storage.get_client(int(client_id)):
            return JSONResponse({"ok": False, "message": "Seleccione un cliente válido."}, status_code=400)
        client_id = int(client_id)
    else:
        client_id = None

    new_pw = str(data.get("password") or "")
    pw_hash = None
    if new_pw:
        if len(new_pw) < 8:
            return JSONResponse({"ok": False, "message": "La nueva contraseña debe tener al menos 8 caracteres."}, status_code=400)
        pw_hash = rbac.hash_password(new_pw)

    perms_in = data.get("permissions")
    perms_json = None
    if isinstance(perms_in, dict):
        perms_json = json.dumps(rbac.parse_permissions(role, json.dumps(perms_in)))

    storage.update_panel_user(
        user_id=user_id,
        display_name=data.get("display_name"),
        email=data.get("email"),
        role=role,
        client_id=client_id,
        set_client_id=True,
        permissions_json=perms_json,
        active=bool(data.get("active")) if "active" in data else None,
        password_hash=pw_hash,
    )
    audit.log_event(request, "user.updated", target=existing["username"], status="ok", detail=f"Rol={role} • ClaveCambiada={bool(pw_hash)}")
    return JSONResponse({"ok": True, "message": f"Usuario '{existing['username']}' actualizado."})


@router.delete("/api/admin/users/{user_id}")
def admin_delete_user(request: Request, user_id: int):
    rbac.require_admin(request)
    existing = storage.get_panel_user_by_id(user_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Usuario no encontrado.")
    storage.delete_panel_user(user_id)
    audit.log_event(request, "user.deleted", target=existing["username"], status="ok")
    return JSONResponse({"ok": True, "message": f"Usuario '{existing['username']}' eliminado."})


# =====================================================================
# 2. PORTAL DEL CLIENTE (ESTRICTAMENTE AISLADO A SU CLIENTE)
# =====================================================================

@router.get("/api/client/overview")
def client_portal_overview(request: Request):
    user = rbac.require_auth(request)
    cid = user.get("client_id")
    if not cid:
        raise HTTPException(status_code=403, detail="Esta vista es exclusiva para cuentas de cliente.")
    cl = storage.get_client(int(cid))
    if not cl or not cl.get("active"):
        raise HTTPException(status_code=403, detail="Cliente inactivo.")

    linked_rows = cl.get("databases") or []
    allowed_dbs = {str(r["db_name"]) for r in linked_rows if r.get("db_name")}
    override_by_db = {str(r["db_name"]): str(r.get("domain_override") or "").strip() for r in linked_rows}

    nginx_map = discovery.parse_nginx_domain_mapping()
    all_dbs = discovery.discover_odoo_databases(nginx_map.get("db_to_domain", {}))
    db_info_map = {str(d.get("name")): d for d in all_dbs if d.get("name")}

    uptime_map = storage.get_uptime_summary_by_domain()
    ssl_map = storage.get_all_ssl_status()

    my_dbs: List[Dict[str, Any]] = []
    for r in linked_rows:
        dbn = str(r["db_name"])
        info = db_info_map.get(dbn, {})
        base_url = override_by_db.get(dbn) or info.get("base_url") or ""
        if base_url and not base_url.startswith(("http://", "https://")):
            base_url = "https://" + base_url
        dom = base_url.replace("https://", "").replace("http://", "").split("/")[0].lower()

        up = uptime_map.get(dom) if dom else None
        sl = ssl_map.get(dom) if dom else None

        my_dbs.append({
            "name": dbn,
            "pg_container": info.get("pg_container") or r.get("pg_container") or "",
            "company_name": info.get("company_name") or cl["name"],
            "version": info.get("version") or "Odoo",
            "size_pretty": info.get("size_pretty") or "--",
            "active_users_count": info.get("active_users_count", 0),
            "base_url": base_url,
            "domain": dom,
            # Indicador SOLO LECTURA de disponibilidad y vigencia SSL del propio dominio
            "uptime": {
                "is_up": up.get("is_up") if up else None,
                "uptime_24h": up.get("uptime_24h") if up else None,
                "latency_ms": up.get("latency_ms") if up else None,
            } if up else None,
            "ssl": {
                "valid": bool(sl.get("valid")) if sl else None,
                "days_left": sl.get("days_left") if sl else None,
                "tls_version": sl.get("tls_version") if sl else "",
            } if sl else None,
        })

    # Respaldos históricos y copias locales descargables SOLO de sus BDs
    all_runs = storage.list_backup_runs(limit=200)
    my_runs = []
    for run in all_runs:
        if run.get("db_name") not in allowed_dbs:
            continue
        try:
            run["destinations"] = json.loads(run.get("destinations_json") or "{}")
        except Exception:
            run["destinations"] = {}
        my_runs.append(run)

    local_files = [
        f for f in backup_manager.list_local_backup_files()
        if f.get("db_name") in allowed_dbs
    ]

    # Resumen solo lectura de su política de respaldos (sin revelar credenciales ni rutas internas del servidor)
    cpol = backup_manager.get_client_backup_policy(int(cid), mask_secrets=True)
    eff_pol = cpol if cpol.get("use_custom") else backup_manager.get_backup_policy(mask_secrets=True)
    dest_labels = []
    if eff_pol.get("local_enabled") and int(eff_pol.get("local_retention_count") or 0) > 0:
        dest_labels.append(f"Copias Locales (retención: {eff_pol.get('local_retention_count')})")
    if eff_pol.get("rclone_enabled"):
        dest_labels.append("Nube (rclone)")
    if eff_pol.get("s3_enabled"):
        dest_labels.append("Almacenamiento S3/R2")

    return JSONResponse({
        "ok": True,
        "client": {
            "id": cl["id"],
            "name": cl["name"],
            "nit": cl.get("nit") or "",
            "contact_email": cl.get("contact_email") or "",
        },
        "user": {
            "username": user["username"],
            "display_name": user["display_name"],
            "email": user.get("email") or "",
            "role": user["role"],
            "permissions": user.get("permissions") or {},
            "totp_enabled": bool(user.get("totp_enabled")),
        },
        "databases": my_dbs,
        "backup_policy_summary": {
            "custom": bool(cpol.get("use_custom")),
            "schedule_enabled": bool(eff_pol.get("schedule_enabled")),
            "schedule_time_utc": f"{int(eff_pol.get('schedule_hour', 2)):02d}:{int(eff_pol.get('schedule_minute', 0)):02d} UTC",
            "format": str(eff_pol.get("backup_format") or "zip").upper(),
            "verify_restore": bool(eff_pol.get("verify_restore", True)),
            "encryption_enabled": bool(eff_pol.get("encryption_enabled")),
            "destinations": dest_labels,
        },
        "backup_runs": my_runs[:50],
        "local_files": local_files,
    })


@router.get("/api/client/notifications")
def client_get_notifications(request: Request):
    user = rbac.require_permission(request, "can_manage_notifications")
    cid = user.get("client_id")
    if not cid:
        raise HTTPException(status_code=403, detail="Solo cuentas de cliente.")
    return JSONResponse({"ok": True, "config": notifications.get_client_notify_config(int(cid), mask_secrets=True)})


@router.post("/api/client/notifications")
async def client_save_notifications(request: Request):
    user = rbac.require_permission(request, "can_manage_notifications")
    cid = user.get("client_id")
    if not cid:
        raise HTTPException(status_code=403, detail="Solo cuentas de cliente.")
    data = await request.json()
    supplied_pw = str(data.get("current_password") or "")
    if not rbac.verify_current_user_password(user, supplied_pw):
        audit.log_event(request, "client.notify_config", target=f"client:{cid}", status="denied", detail="Contraseña actual incorrecta")
        return JSONResponse({"ok": False, "message": "Tu contraseña actual es incorrecta."}, status_code=403)

    cfg_in = data.get("config") if isinstance(data.get("config"), dict) else data
    saved = notifications.save_client_notify_config(int(cid), cfg_in)
    active_ch = [k.replace("_enabled", "") for k in ("telegram_enabled", "webhook_enabled", "smtp_enabled") if saved.get(k)]
    audit.log_event(request, "client.notify_config", target=f"client:{cid}", status="ok", detail=f"Canales: {','.join(active_ch) or 'ninguno'}")
    return JSONResponse({"ok": True, "config": saved, "message": "Tus canales de notificación fueron guardados."})


@router.post("/api/client/notifications/test")
def client_test_notifications(request: Request):
    user = rbac.require_permission(request, "can_manage_notifications")
    cid = user.get("client_id")
    if not cid:
        raise HTTPException(status_code=403, detail="Solo cuentas de cliente.")
    results = notifications.dispatch_client_notification(
        client_id=int(cid),
        event_type="test",
        severity="info",
        target=user.get("client_name") or f"Cliente #{cid}",
        title="Prueba de Notificaciones — Portal de Cliente SOS",
        detail=f"Mensaje de verificación enviado por {user['username']}.",
    )
    if not results:
        return JSONResponse({"ok": False, "message": "No tienes ningún canal habilitado. Activa y guarda Telegram, Webhook o SMTP primero."}, status_code=400)
    ok_all = all(r[1] for r in results)
    summary = " | ".join(f"{ch}: {'OK' if ok else err}" for ch, ok, err in results)
    return JSONResponse({"ok": ok_all, "message": summary}, status_code=200 if ok_all else 502)


# =====================================================================
# 3. GESTIÓN DE CUENTA PROPIA (CONTRASEÑA, 2FA TOTP Y SESIONES PROPIAS)
# =====================================================================

@router.get("/api/account/me")
def account_me(request: Request):
    user = rbac.require_auth(request)
    current_sid = getattr(request.state, "sid", "")
    raw_sessions = storage.list_active_sessions(max_age_seconds=security_auth.SESSION_MAX_AGE, username=user["username"])
    sessions_out = [
        {
            "session_id": security_auth.public_session_id(s["sid"]),
            "ip": s["ip"],
            "device": security_auth._summarize_ua(s["user_agent"]),
            "last_seen": s["last_seen"],
            "is_current": s["sid"] == current_sid,
        }
        for s in raw_sessions
    ]
    return JSONResponse({
        "ok": True,
        "user": {
            "username": user["username"],
            "display_name": user["display_name"],
            "email": user.get("email") or "",
            "role": user["role"],
            "client_name": user.get("client_name") or "",
            "totp_enabled": bool(user.get("totp_enabled")),
            "is_env_admin": bool(user.get("is_env_admin")),
        },
        "active_sessions": sessions_out,
    })


@router.post("/api/account/password")
async def account_change_password(request: Request):
    user = rbac.require_auth(request)
    if user.get("is_env_admin"):
        return JSONResponse({"ok": False, "message": "La clave del administrador principal se gestiona desde .env."}, status_code=400)
    data = await request.json()
    cur_pw = str(data.get("current_password") or "")
    new_pw = str(data.get("new_password") or "")
    if not rbac.verify_current_user_password(user, cur_pw):
        return JSONResponse({"ok": False, "message": "La contraseña actual es incorrecta."}, status_code=403)
    if len(new_pw) < 8:
        return JSONResponse({"ok": False, "message": "La nueva contraseña debe tener al menos 8 caracteres."}, status_code=400)

    storage.update_panel_user(int(user["id"]), password_hash=rbac.hash_password(new_pw))
    audit.log_event(request, "account.password_changed", target=user["username"], status="ok")
    return JSONResponse({"ok": True, "message": "Contraseña actualizada correctamente."})


@router.post("/api/account/2fa/setup")
def account_setup_2fa(request: Request):
    user = rbac.require_auth(request)
    if user.get("is_env_admin"):
        raise HTTPException(status_code=400, detail="Use el panel de Auditoría y 2FA.")
    secret = pyotp.random_base32()
    storage.set_setting(f"totp_pending_user_{user['id']}", secret)
    import branding as _branding
    issuer_portal = f"{_branding.get_brand_config()['short_name']} Cloud Portal"
    uri = pyotp.totp.TOTP(secret).provisioning_uri(name=user["username"], issuer_name=issuer_portal)
    return JSONResponse({"ok": True, "secret": secret, "qr_svg": security_auth._generate_qr_svg(uri)})


@router.post("/api/account/2fa/enable")
async def account_enable_2fa(request: Request):
    user = rbac.require_auth(request)
    if user.get("is_env_admin"):
        raise HTTPException(status_code=400, detail="Use el panel de Auditoría y 2FA.")
    data = await request.json()
    cur_pw = str(data.get("current_password") or "")
    code = str(data.get("code") or "").strip().replace(" ", "")
    if not rbac.verify_current_user_password(user, cur_pw):
        return JSONResponse({"ok": False, "message": "Contraseña actual incorrecta."}, status_code=403)
    pending = storage.get_setting(f"totp_pending_user_{user['id']}", "")
    if not pending:
        return JSONResponse({"ok": False, "message": "Genere primero el código QR."}, status_code=400)
    if not (code.isdigit() and len(code) == 6 and pyotp.TOTP(pending).verify(code, valid_window=1)):
        return JSONResponse({"ok": False, "message": "Código de 6 dígitos inválido."}, status_code=400)

    backup_codes = [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(6)]
    backup_hashes = [security_auth._hash_backup_code(c) for c in backup_codes]
    storage.update_panel_user_totp(int(user["id"]), True, pending, json.dumps(backup_hashes))
    storage.delete_setting(f"totp_pending_user_{user['id']}")
    audit.log_event(request, "account.2fa_enabled", target=user["username"], status="ok")
    return JSONResponse({"ok": True, "backup_codes": backup_codes, "message": "2FA activado en tu cuenta."})


@router.post("/api/account/2fa/disable")
async def account_disable_2fa(request: Request):
    user = rbac.require_auth(request)
    if user.get("is_env_admin"):
        raise HTTPException(status_code=400, detail="Use el panel de Auditoría y 2FA.")
    data = await request.json()
    cur_pw = str(data.get("current_password") or "")
    code = str(data.get("code") or "")
    if not rbac.verify_current_user_password(user, cur_pw):
        return JSONResponse({"ok": False, "message": "Contraseña actual incorrecta."}, status_code=403)
    ok_code, _ = security_auth.verify_2fa_code(code, user_id=int(user["id"]))
    if not ok_code:
        return JSONResponse({"ok": False, "message": "Código 2FA o de respaldo inválido."}, status_code=403)
    storage.update_panel_user_totp(int(user["id"]), False, "", "[]")
    audit.log_event(request, "account.2fa_disabled", target=user["username"], status="ok")
    return JSONResponse({"ok": True, "message": "2FA desactivado en tu cuenta."})


@router.post("/api/account/sessions/revoke-others")
def account_revoke_other_sessions(request: Request):
    user = rbac.require_auth(request)
    current_sid = getattr(request.state, "sid", "")
    count = storage.revoke_other_sessions(current_sid, username=user["username"])
    audit.log_event(request, "account.sessions_revoked", target=user["username"], status="ok", detail=f"{count} sesiones cerradas")
    return JSONResponse({"ok": True, "message": f"Se cerraron {count} sesiones adicionales."})
