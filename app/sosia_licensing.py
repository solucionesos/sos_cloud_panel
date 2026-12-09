"""Módulo de Licenciamiento Centralizado para SoSIA (Asistente Gerencial IA).

Gestiona directamente los tenants/licencias de SoSIA en la base de datos
PostgreSQL central (`sosia` en `postgres16_central`), permitiendo administrar
cuotas de tokens, estados activo/suspendido, pool compartido, días de corte,
conexión Odoo/MCP y reinicio de cuotas desde el apartado unificado "Licencias SOS".
"""
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import bcrypt
import psycopg2
from psycopg2.extras import RealDictCursor
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

import audit

router = APIRouter()

USERNAME_RE = re.compile(r"^[a-zA-Z0-9._@-]{2,120}$")


def _is_panel_admin(request: Request) -> bool:
    try:
        import rbac  # type: ignore
        rbac.require_admin(request)
        return True
    except ImportError:
        import main as panel_main
        return panel_main.is_authenticated(request)
    except HTTPException:
        return False


def _get_sosia_pg_conn():
    host = os.environ.get("SOSIA_PG_HOST") or os.environ.get("PG_HOST", "postgres16_central")
    port = int(os.environ.get("SOSIA_PG_PORT") or os.environ.get("PG_PORT", "5432"))
    user = os.environ.get("SOSIA_PG_USER") or os.environ.get("PG_USER", "odoo")
    password = os.environ.get("SOSIA_PG_PASSWORD")
    if password is None:
        password = os.environ.get("PG_PASSWORD", "odoo")
    dbname = os.environ.get("SOSIA_PG_DB", "sosia")
    return psycopg2.connect(
        host=host,
        port=port,
        user=user,
        password=password,
        dbname=dbname,
        connect_timeout=4,
    )


def _hash_password_bcrypt_2a(raw_password: str) -> str:
    """Genera hash bcrypt $2a$12$ 100% compatible con bcryptjs de SoSIA."""
    salt = bcrypt.gensalt(rounds=12, prefix=b"2a")
    return bcrypt.hashpw(raw_password.encode("utf-8"), salt).decode("utf-8")


def _serialize_tenant(row: Dict[str, Any]) -> Dict[str, Any]:
    token_limit = int(row.get("token_limit") or 0)
    total_tokens = int(row.get("total_tokens") or 0)
    pct = round((total_tokens / token_limit) * 100, 1) if token_limit > 0 else 0.0
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "company_name": row["company_name"],
        "odoo_url": row.get("odoo_url") or "",
        "odoo_version": row.get("odoo_version") or "18",
        "mcp_endpoint": row.get("mcp_endpoint") or "",
        "has_mcp_token": bool((row.get("mcp_token") or "").strip()),
        "llm_model": row.get("llm_model") or "",
        "llm_base_url": row.get("llm_base_url") or "",
        "active": bool(row.get("active")),
        "shared_pool": bool(row.get("shared_pool")),
        "billing_cutoff_day": int(row.get("billing_cutoff_day") or 1),
        "last_reset_date": row.get("last_reset_date") or "",
        "token_limit": token_limit,
        "user_tokens": int(row.get("user_tokens") or 0),
        "prompt_tokens": int(row.get("prompt_tokens") or 0),
        "completion_tokens": int(row.get("completion_tokens") or 0),
        "total_tokens": total_tokens,
        "usage_pct": pct,
        "created_at": row["created_at"].isoformat() if row.get("created_at") else None,
        "updated_at": row["updated_at"].isoformat() if row.get("updated_at") else None,
    }


def _validate_tenant_input(body: Dict[str, Any], is_create: bool) -> Dict[str, Any]:
    username = str(body.get("username") or "").strip().lower()
    if not USERNAME_RE.match(username):
        raise HTTPException(
            status_code=400,
            detail="Usuario inválido. Use 2-120 caracteres (letras, números, '.', '_', '@', '-').",
        )

    password = str(body.get("password") or "")
    if is_create and len(password) < 6:
        raise HTTPException(status_code=400, detail="La contraseña debe tener al menos 6 caracteres.")
    if password and len(password) < 6:
        raise HTTPException(status_code=400, detail="La nueva contraseña debe tener al menos 6 caracteres.")

    company_name = str(body.get("company_name") or "").strip()
    if not company_name:
        raise HTTPException(status_code=400, detail="El nombre de la empresa es obligatorio.")

    role = str(body.get("role") or "user").strip().lower()
    if role not in ("user", "admin"):
        role = "user"

    odoo_url = str(body.get("odoo_url") or "").strip().rstrip("/")
    if odoo_url and not (odoo_url.startswith("http://") or odoo_url.startswith("https://")):
        raise HTTPException(status_code=400, detail="La URL de Odoo debe iniciar con http:// o https://")

    odoo_version = str(body.get("odoo_version") or "18").strip()[:20]
    mcp_endpoint = str(body.get("mcp_endpoint") or "").strip()
    mcp_token = str(body.get("mcp_token") or "").strip()
    clear_mcp_token = bool(body.get("clear_mcp_token", False))
    llm_model = str(body.get("llm_model") or "").strip()[:120]
    llm_base_url = str(body.get("llm_base_url") or "").strip()

    active = bool(body.get("active", True))
    shared_pool = bool(body.get("shared_pool", True))

    try:
        billing_cutoff_day = int(body.get("billing_cutoff_day", 1))
        billing_cutoff_day = max(1, min(31, billing_cutoff_day))
    except (TypeError, ValueError):
        billing_cutoff_day = 1

    try:
        token_limit = int(body.get("token_limit", 0))
        if token_limit < 0:
            token_limit = 0
    except (TypeError, ValueError):
        token_limit = 0

    return {
        "username": username,
        "password": password,
        "company_name": company_name[:255],
        "role": role,
        "odoo_url": odoo_url,
        "odoo_version": odoo_version,
        "mcp_endpoint": mcp_endpoint,
        "mcp_token": mcp_token,
        "clear_mcp_token": clear_mcp_token,
        "llm_model": llm_model,
        "llm_base_url": llm_base_url,
        "active": active,
        "shared_pool": shared_pool,
        "billing_cutoff_day": billing_cutoff_day,
        "token_limit": token_limit,
    }


@router.get("/api/sos-licenses/sosia/tenants")
async def list_sosia_tenants(request: Request):
    if not _is_panel_admin(request):
        raise HTTPException(status_code=401, detail="No autorizado")
    try:
        with _get_sosia_pg_conn() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(
                    """
                    SELECT id, username, role, company_name, odoo_url, odoo_version,
                           mcp_endpoint, mcp_token, llm_model, llm_base_url,
                           active, shared_pool, billing_cutoff_day, last_reset_date,
                           token_limit, user_tokens, prompt_tokens, completion_tokens,
                           total_tokens, created_at, updated_at
                    FROM tenants
                    ORDER BY active DESC, id ASC
                    """
                )
                rows = cur.fetchall()
    except Exception as exc:
        return JSONResponse(
            {
                "ok": False,
                "available": False,
                "message": f"No se pudo conectar a la base de datos SoSIA: {exc}",
                "data": [],
                "summary": {},
            }
        )

    items = [_serialize_tenant(dict(r)) for r in rows]
    summary = {
        "total": len(items),
        "active": sum(1 for x in items if x["active"]),
        "suspended": sum(1 for x in items if not x["active"]),
        "total_tokens_used": sum(x["total_tokens"] for x in items),
        "with_limit": sum(1 for x in items if x["token_limit"] > 0),
        "near_limit": sum(1 for x in items if x["token_limit"] > 0 and x["usage_pct"] >= 80.0),
    }
    return JSONResponse({"ok": True, "available": True, "data": items, "summary": summary})


@router.post("/api/sos-licenses/sosia/tenants")
async def create_sosia_tenant(request: Request):
    if not _is_panel_admin(request):
        raise HTTPException(status_code=401, detail="No autorizado")
    body = await request.json()
    data = _validate_tenant_input(body, is_create=True)
    pw_hash = _hash_password_bcrypt_2a(data["password"])

    try:
        with _get_sosia_pg_conn() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(
                    """
                    INSERT INTO tenants (
                        username, password_hash, role, company_name, odoo_url, odoo_version,
                        mcp_endpoint, mcp_token, llm_model, llm_base_url,
                        active, shared_pool, billing_cutoff_day, token_limit
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s, %s
                    )
                    RETURNING id, username, role, company_name, odoo_url, odoo_version,
                              mcp_endpoint, mcp_token, llm_model, llm_base_url,
                              active, shared_pool, billing_cutoff_day, last_reset_date,
                              token_limit, user_tokens, prompt_tokens, completion_tokens,
                              total_tokens, created_at, updated_at
                    """,
                    (
                        data["username"],
                        pw_hash,
                        data["role"],
                        data["company_name"],
                        data["odoo_url"],
                        data["odoo_version"],
                        data["mcp_endpoint"],
                        data["mcp_token"],
                        data["llm_model"],
                        data["llm_base_url"],
                        data["active"],
                        data["shared_pool"],
                        data["billing_cutoff_day"],
                        data["token_limit"],
                    ),
                )
                row = cur.fetchone()
                conn.commit()
    except psycopg2.errors.UniqueViolation:
        raise HTTPException(
            status_code=409,
            detail=f"Ya existe una licencia SoSIA con el usuario '{data['username']}'.",
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error creando licencia SoSIA: {exc}")

    audit.log_event(
        "sosia_license_create",
        target=data["username"],
        details=f"Empresa: {data['company_name']}, límite: {data['token_limit']}",
        ip=request.client.host if request.client else "",
    )
    return JSONResponse({"ok": True, "data": _serialize_tenant(dict(row))}, status_code=201)


@router.put("/api/sos-licenses/sosia/tenants/{tenant_id}")
async def update_sosia_tenant(request: Request, tenant_id: int):
    if not _is_panel_admin(request):
        raise HTTPException(status_code=401, detail="No autorizado")
    body = await request.json()
    data = _validate_tenant_input(body, is_create=False)

    sets: List[str] = [
        "username = %s",
        "role = %s",
        "company_name = %s",
        "odoo_url = %s",
        "odoo_version = %s",
        "mcp_endpoint = %s",
        "llm_model = %s",
        "llm_base_url = %s",
        "active = %s",
        "shared_pool = %s",
        "billing_cutoff_day = %s",
        "token_limit = %s",
        "updated_at = NOW()",
    ]
    params: List[Any] = [
        data["username"],
        data["role"],
        data["company_name"],
        data["odoo_url"],
        data["odoo_version"],
        data["mcp_endpoint"],
        data["llm_model"],
        data["llm_base_url"],
        data["active"],
        data["shared_pool"],
        data["billing_cutoff_day"],
        data["token_limit"],
    ]

    if data["password"]:
        sets.append("password_hash = %s")
        params.append(_hash_password_bcrypt_2a(data["password"]))

    if data["clear_mcp_token"]:
        sets.append("mcp_token = ''")
    elif data["mcp_token"]:
        sets.append("mcp_token = %s")
        params.append(data["mcp_token"])

    params.append(tenant_id)
    sql = (
        f"UPDATE tenants SET {', '.join(sets)} WHERE id = %s "
        "RETURNING id, username, role, company_name, odoo_url, odoo_version, "
        "mcp_endpoint, mcp_token, llm_model, llm_base_url, active, shared_pool, "
        "billing_cutoff_day, last_reset_date, token_limit, user_tokens, "
        "prompt_tokens, completion_tokens, total_tokens, created_at, updated_at"
    )

    try:
        with _get_sosia_pg_conn() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(sql, params)
                row = cur.fetchone()
                if not row:
                    raise HTTPException(status_code=404, detail="Licencia SoSIA no encontrada.")
                conn.commit()
    except HTTPException:
        raise
    except psycopg2.errors.UniqueViolation:
        raise HTTPException(
            status_code=409,
            detail=f"El usuario '{data['username']}' ya pertenece a otra licencia SoSIA.",
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error actualizando licencia SoSIA: {exc}")

    audit.log_event(
        "sosia_license_update",
        target=data["username"],
        details=f"Empresa: {data['company_name']}, activa: {data['active']}, límite: {data['token_limit']}",
        ip=request.client.host if request.client else "",
    )
    return JSONResponse({"ok": True, "data": _serialize_tenant(dict(row))})


@router.post("/api/sos-licenses/sosia/tenants/{tenant_id}/toggle")
async def toggle_sosia_tenant(request: Request, tenant_id: int):
    if not _is_panel_admin(request):
        raise HTTPException(status_code=401, detail="No autorizado")
    with _get_sosia_pg_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT id, username, active FROM tenants WHERE id = %s", (tenant_id,))
            existing = cur.fetchone()
            if not existing:
                raise HTTPException(status_code=404, detail="Licencia SoSIA no encontrada.")
            new_state = not bool(existing["active"])
            cur.execute(
                "UPDATE tenants SET active = %s, updated_at = NOW() WHERE id = %s",
                (new_state, tenant_id),
            )
            conn.commit()

    audit.log_event(
        "sosia_license_toggle",
        target=existing["username"],
        details=f"Estado cambiado a {'ACTIVA' if new_state else 'SUSPENDIDA'}",
        ip=request.client.host if request.client else "",
    )
    return JSONResponse({"ok": True, "active": new_state})


@router.post("/api/sos-licenses/sosia/tenants/{tenant_id}/reset-quota")
async def reset_sosia_quota(request: Request, tenant_id: int):
    if not _is_panel_admin(request):
        raise HTTPException(status_code=401, detail="No autorizado")
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    with _get_sosia_pg_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                "SELECT id, username, company_name, shared_pool FROM tenants WHERE id = %s",
                (tenant_id,),
            )
            existing = cur.fetchone()
            if not existing:
                raise HTTPException(status_code=404, detail="Licencia SoSIA no encontrada.")

            if existing["shared_pool"]:
                cur.execute(
                    """
                    UPDATE tenants
                    SET user_tokens = 0, prompt_tokens = 0, completion_tokens = 0,
                        total_tokens = 0, last_reset_date = %s, updated_at = NOW()
                    WHERE id = %s OR (company_name = %s AND shared_pool = TRUE)
                    """,
                    (today_str, tenant_id, existing["company_name"]),
                )
            else:
                cur.execute(
                    """
                    UPDATE tenants
                    SET user_tokens = 0, prompt_tokens = 0, completion_tokens = 0,
                        total_tokens = 0, last_reset_date = %s, updated_at = NOW()
                    WHERE id = %s
                    """,
                    (today_str, tenant_id),
                )
            reset_count = cur.rowcount
            conn.commit()

    audit.log_event(
        "sosia_quota_reset",
        target=existing["username"],
        details=f"Cuota reiniciada ({reset_count} licencia(s) afectadas)",
        ip=request.client.host if request.client else "",
    )
    return JSONResponse(
        {
            "ok": True,
            "reset_count": reset_count,
            "message": f"Cuota reiniciada para {existing['username']} ({reset_count} registro(s)).",
        }
    )


@router.delete("/api/sos-licenses/sosia/tenants/{tenant_id}")
async def delete_sosia_tenant(request: Request, tenant_id: int):
    if not _is_panel_admin(request):
        raise HTTPException(status_code=401, detail="No autorizado")
    with _get_sosia_pg_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT id, username FROM tenants WHERE id = %s", (tenant_id,))
            existing = cur.fetchone()
            if not existing:
                raise HTTPException(status_code=404, detail="Licencia SoSIA no encontrada.")
            if existing["username"] == "admin":
                raise HTTPException(
                    status_code=400,
                    detail="No se puede eliminar la cuenta administradora principal 'admin' de SoSIA.",
                )
            cur.execute("DELETE FROM tenants WHERE id = %s", (tenant_id,))
            conn.commit()

    audit.log_event(
        "sosia_license_delete",
        target=existing["username"],
        details="Licencia SoSIA eliminada",
        ip=request.client.host if request.client else "",
    )
    return JSONResponse({"ok": True, "message": f"Licencia '{existing['username']}' eliminada."})
