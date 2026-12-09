"""Módulo de Licenciamiento Centralizado para SOS Comercial.

Se registra ÚNICAMENTE cuando la variable de entorno:
    ENABLE_SOS_COMERCIAL_LICENSING=true

En despliegues donde la variable no existe o es 'false' (por ejemplo Táctica Web),
este router no se monta y no expone rutas ni elementos de interfaz.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

router = APIRouter()
templates = Jinja2Templates(directory="templates")

COMPANY_CODE_RE = re.compile(r"^[A-Z0-9_-]{3,32}$")
HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")

DEFAULT_MODULES: Dict[str, bool] = {
    "catalog": True,
    "pricelists": False,
    "customers": True,
    "create_customers": False,
    "visits_gps": True,
    "visit_photos": False,
    "routes": True,
    "orders": True,
    "payments_portfolio": False,
    "whatsapp_receipts": True,
}

MODULE_LABELS: List[Dict[str, str]] = [
    {"key": "catalog", "label": "Catálogo de Productos", "desc": "Productos, stock, categorías y búsqueda"},
    {"key": "pricelists", "label": "Tarifas / Listas de Precios", "desc": "Precios por cliente, descuentos e impuestos"},
    {"key": "customers", "label": "Directorio de Clientes", "desc": "Clientes asignados por asesor y ficha comercial"},
    {"key": "create_customers", "label": "Creación de Clientes", "desc": "Registro de nuevos prospectos desde campo"},
    {"key": "visits_gps", "label": "Visitas GPS y Mapa", "desc": "Check-in/out, conceptos dinámicos y mapa Leaflet"},
    {"key": "visit_photos", "label": "Evidencia Fotográfica", "desc": "Captura de fotos en visitas comerciales"},
    {"key": "routes", "label": "Rutero Comercial (Planeado vs Ejecutado)", "desc": "Ruta diaria por asesor, avance y botón Cómo llegar"},
    {"key": "orders", "label": "Toma de Pedidos Offline", "desc": "Carrito de ventas, crédito e histórico"},
    {"key": "payments_portfolio", "label": "Cartera y Recaudos", "desc": "Facturas pendientes, mora y registro de pagos"},
    {"key": "whatsapp_receipts", "label": "Comprobantes PDF y WhatsApp", "desc": "Generación local de recibo PDF y envío por WhatsApp"},
]

DEFAULT_BRANDING: Dict[str, str] = {
    "app_title": "SOS Comercial",
    "primary_color": "#E17726",
    "secondary_color": "#51344D",
    "logo_url": "",
}


def _db_path() -> str:
    return os.environ.get("SOS_COMERCIAL_DB_PATH", "/app/data/sos_comercial_licenses.db")


def _license_secret() -> str:
    secret = os.environ.get("SOS_COMERCIAL_LICENSE_SECRET") or os.environ.get("PANEL_SESSION_SECRET")
    if secret:
        return secret
    import main as panel_main
    return panel_main.PANEL_SESSION_SECRET


def _get_conn() -> sqlite3.Connection:
    path = _db_path()
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sos_comercial_licenses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                company_code TEXT UNIQUE NOT NULL,
                company_name TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                plan_name TEXT NOT NULL DEFAULT 'Estándar',
                expires_at TEXT,
                offline_grace_days INTEGER NOT NULL DEFAULT 7,
                max_users INTEGER NOT NULL DEFAULT 5,
                odoo_base_url TEXT NOT NULL,
                odoo_database TEXT NOT NULL,
                odoo_version TEXT NOT NULL DEFAULT '15.0',
                modules_json TEXT NOT NULL,
                branding_json TEXT NOT NULL,
                notes TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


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


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_modules(raw: Any) -> Dict[str, bool]:
    result = dict(DEFAULT_MODULES)
    if isinstance(raw, dict):
        for key in result:
            if key in raw:
                result[key] = bool(raw[key])
    return result


def _normalize_branding(raw: Any) -> Dict[str, str]:
    result = dict(DEFAULT_BRANDING)
    if isinstance(raw, dict):
        title = str(raw.get("app_title") or "").strip()
        if title:
            result["app_title"] = title[:60]
        primary = str(raw.get("primary_color") or "").strip()
        if HEX_COLOR_RE.match(primary):
            result["primary_color"] = primary.upper()
        secondary = str(raw.get("secondary_color") or "").strip()
        if HEX_COLOR_RE.match(secondary):
            result["secondary_color"] = secondary.upper()
        logo = str(raw.get("logo_url") or "").strip()
        if logo.startswith(("http://", "https://", "")):
            result["logo_url"] = logo[:500]
    return result


def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    modules = _normalize_modules(json.loads(row["modules_json"]))
    branding = _normalize_branding(json.loads(row["branding_json"]))
    return {
        "id": row["id"],
        "company_code": row["company_code"],
        "company_name": row["company_name"],
        "status": row["status"],
        "plan_name": row["plan_name"],
        "expires_at": row["expires_at"] or "",
        "offline_grace_days": row["offline_grace_days"],
        "max_users": row["max_users"],
        "odoo_base_url": row["odoo_base_url"],
        "odoo_database": row["odoo_database"],
        "odoo_version": row["odoo_version"],
        "modules": modules,
        "branding": branding,
        "notes": row["notes"] or "",
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _sign_bootstrap_payload(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hmac.new(
        _license_secret().encode("utf-8"),
        canonical,
        hashlib.sha256,
    ).digest()
    return base64.b64encode(digest).decode("ascii")


def _is_expired(expires_at: Optional[str]) -> bool:
    if not expires_at:
        return False
    text = expires_at.strip()
    if not text:
        return False
    try:
        if len(text) == 10:
            exp_dt = datetime.strptime(text, "%Y-%m-%d").replace(
                hour=23, minute=59, second=59, tzinfo=timezone.utc
            )
        else:
            exp_dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) > exp_dt
    except ValueError:
        return False


def _validate_license_input(body: Dict[str, Any]) -> Dict[str, Any]:
    company_code = str(body.get("company_code") or "").strip().upper()
    if not COMPANY_CODE_RE.match(company_code):
        raise HTTPException(
            status_code=400,
            detail="El código de empresa debe tener entre 3 y 32 caracteres (A-Z, 0-9, _ o -).",
        )

    company_name = str(body.get("company_name") or "").strip()
    if not company_name:
        raise HTTPException(status_code=400, detail="El nombre de la empresa es obligatorio.")

    odoo_base_url = str(body.get("odoo_base_url") or "").strip().rstrip("/")
    if not odoo_base_url.startswith(("http://", "https://")):
        raise HTTPException(
            status_code=400,
            detail="La URL de Odoo debe iniciar con http:// o https://.",
        )

    odoo_database = str(body.get("odoo_database") or "").strip()
    if not odoo_database:
        raise HTTPException(status_code=400, detail="El nombre de la base de datos Odoo es obligatorio.")

    status = str(body.get("status") or "active").strip().lower()
    if status not in ("active", "suspended"):
        status = "active"

    odoo_version = str(body.get("odoo_version") or "15.0").strip()
    if odoo_version not in ("15.0", "16.0", "17.0", "18.0", "19.0"):
        odoo_version = "15.0"

    plan_name = str(body.get("plan_name") or "Estándar").strip()[:60]
    expires_at = str(body.get("expires_at") or "").strip() or None

    try:
        offline_grace_days = max(1, min(90, int(body.get("offline_grace_days", 7))))
    except (TypeError, ValueError):
        offline_grace_days = 7

    try:
        max_users = max(1, min(5000, int(body.get("max_users", 5))))
    except (TypeError, ValueError):
        max_users = 5

    modules = _normalize_modules(body.get("modules"))
    branding = _normalize_branding(body.get("branding"))
    notes = str(body.get("notes") or "").strip()[:1000]

    return {
        "company_code": company_code,
        "company_name": company_name,
        "status": status,
        "plan_name": plan_name,
        "expires_at": expires_at,
        "offline_grace_days": offline_grace_days,
        "max_users": max_users,
        "odoo_base_url": odoo_base_url,
        "odoo_database": odoo_database,
        "odoo_version": odoo_version,
        "modules": modules,
        "branding": branding,
        "notes": notes,
    }


# Inicializar tabla al cargar el router
init_db()


# ==================== VISTAS ADMIN (SESIÓN DEL PANEL) ====================

@router.get("/sos-comercial/licenses", response_class=HTMLResponse)
async def licenses_page(request: Request):
    if not _is_panel_admin(request):
        return RedirectResponse(url="/login", status_code=302)
    return templates.TemplateResponse(
        "sos_comercial_licenses.html",
        {
            "request": request,
            "module_labels": MODULE_LABELS,
            "default_branding": DEFAULT_BRANDING,
        },
    )


@router.get("/api/sos-comercial/admin/licenses")
async def list_licenses(request: Request):
    if not _is_panel_admin(request):
        raise HTTPException(status_code=401, detail="No autorizado")
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM sos_comercial_licenses ORDER BY updated_at DESC, id DESC"
        ).fetchall()
    return JSONResponse({"ok": True, "data": [_row_to_dict(r) for r in rows]})


@router.post("/api/sos-comercial/admin/licenses")
async def create_license(request: Request):
    if not _is_panel_admin(request):
        raise HTTPException(status_code=401, detail="No autorizado")
    body = await request.json()
    data = _validate_license_input(body)
    now = _now_utc_iso()

    try:
        with _get_conn() as conn:
            cur = conn.execute(
                """
                INSERT INTO sos_comercial_licenses (
                    company_code, company_name, status, plan_name, expires_at,
                    offline_grace_days, max_users, odoo_base_url, odoo_database,
                    odoo_version, modules_json, branding_json, notes, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data["company_code"],
                    data["company_name"],
                    data["status"],
                    data["plan_name"],
                    data["expires_at"],
                    data["offline_grace_days"],
                    data["max_users"],
                    data["odoo_base_url"],
                    data["odoo_database"],
                    data["odoo_version"],
                    json.dumps(data["modules"]),
                    json.dumps(data["branding"]),
                    data["notes"],
                    now,
                    now,
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM sos_comercial_licenses WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail=f"Ya existe una licencia con el código '{data['company_code']}'.",
        )

    return JSONResponse({"ok": True, "data": _row_to_dict(row)}, status_code=201)


@router.put("/api/sos-comercial/admin/licenses/{license_id}")
async def update_license(request: Request, license_id: int):
    if not _is_panel_admin(request):
        raise HTTPException(status_code=401, detail="No autorizado")
    body = await request.json()
    data = _validate_license_input(body)
    now = _now_utc_iso()

    try:
        with _get_conn() as conn:
            cur = conn.execute(
                """
                UPDATE sos_comercial_licenses
                SET company_code = ?, company_name = ?, status = ?, plan_name = ?,
                    expires_at = ?, offline_grace_days = ?, max_users = ?,
                    odoo_base_url = ?, odoo_database = ?, odoo_version = ?,
                    modules_json = ?, branding_json = ?, notes = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    data["company_code"],
                    data["company_name"],
                    data["status"],
                    data["plan_name"],
                    data["expires_at"],
                    data["offline_grace_days"],
                    data["max_users"],
                    data["odoo_base_url"],
                    data["odoo_database"],
                    data["odoo_version"],
                    json.dumps(data["modules"]),
                    json.dumps(data["branding"]),
                    data["notes"],
                    now,
                    license_id,
                ),
            )
            if cur.rowcount == 0:
                raise HTTPException(status_code=404, detail="Licencia no encontrada.")
            conn.commit()
            row = conn.execute(
                "SELECT * FROM sos_comercial_licenses WHERE id = ?", (license_id,)
            ).fetchone()
    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail=f"El código '{data['company_code']}' ya pertenece a otra empresa.",
        )

    return JSONResponse({"ok": True, "data": _row_to_dict(row)})


@router.delete("/api/sos-comercial/admin/licenses/{license_id}")
async def delete_license(request: Request, license_id: int):
    if not _is_panel_admin(request):
        raise HTTPException(status_code=401, detail="No autorizado")
    with _get_conn() as conn:
        cur = conn.execute("DELETE FROM sos_comercial_licenses WHERE id = ?", (license_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Licencia no encontrada.")
    return JSONResponse({"ok": True, "message": "Licencia eliminada correctamente."})


# ==================== ENDPOINT PÚBLICO PARA APP ANDROID ====================

@router.post("/api/sos-comercial/bootstrap")
async def bootstrap_license(request: Request):
    """Devuelve configuración Odoo, módulos contratados, branding y firma HMAC."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(
            {
                "ok": False,
                "data": None,
                "meta": {},
                "error": {"code": "INVALID_JSON", "message": "Cuerpo JSON inválido."},
            },
            status_code=400,
        )

    company_code = str(body.get("company_code") or "").strip().upper()
    if not company_code:
        return JSONResponse(
            {
                "ok": False,
                "data": None,
                "meta": {},
                "error": {
                    "code": "MISSING_COMPANY_CODE",
                    "message": "Debe indicar el código de empresa.",
                },
            },
            status_code=400,
        )

    with _get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM sos_comercial_licenses WHERE company_code = ?",
            (company_code,),
        ).fetchone()

    if not row:
        return JSONResponse(
            {
                "ok": False,
                "data": None,
                "meta": {},
                "error": {
                    "code": "COMPANY_NOT_FOUND",
                    "message": "Código de empresa no encontrado. Verifique con su administrador.",
                },
            },
            status_code=404,
        )

    lic = _row_to_dict(row)
    if lic["status"] != "active":
        return JSONResponse(
            {
                "ok": False,
                "data": None,
                "meta": {},
                "error": {
                    "code": "LICENSE_SUSPENDED",
                    "message": "La licencia de esta empresa se encuentra suspendida.",
                },
            },
            status_code=403,
        )

    if _is_expired(lic["expires_at"]):
        return JSONResponse(
            {
                "ok": False,
                "data": None,
                "meta": {},
                "error": {
                    "code": "LICENSE_EXPIRED",
                    "message": "La licencia de esta empresa ha vencido. Contacte a Soluciones Open Source.",
                },
            },
            status_code=403,
        )

    issued_at = _now_utc_iso()
    unsigned_payload = {
        "company_code": lic["company_code"],
        "company_name": lic["company_name"],
        "status": lic["status"],
        "plan_name": lic["plan_name"],
        "expires_at": lic["expires_at"] or None,
        "offline_grace_days": lic["offline_grace_days"],
        "max_users": lic["max_users"],
        "odoo": {
            "base_url": lic["odoo_base_url"],
            "database": lic["odoo_database"],
            "version": lic["odoo_version"],
        },
        "modules": lic["modules"],
        "branding": lic["branding"],
        "issued_at": issued_at,
    }
    signature = _sign_bootstrap_payload(unsigned_payload)
    signed_data = dict(unsigned_payload)
    signed_data["license_signature"] = signature

    return JSONResponse({"ok": True, "data": signed_data, "meta": {}, "error": None})
