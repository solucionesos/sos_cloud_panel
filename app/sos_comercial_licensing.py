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

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

router = APIRouter()
templates = Jinja2Templates(directory="templates")

COMPANY_CODE_RE = re.compile(r"^[A-Z0-9_-]{3,32}$")
HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")

DEFAULT_MODULES: Dict[str, bool] = {
    # SOS Comercial (App Móvil)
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
    "store_assistant": False,
    # SOS Agente (Chatbot IA Omnicanal)
    "agente_enabled": False,
    "agente_whatsapp": False,
    "agente_campaigns": False,
    "agente_social": False,
    "agente_webchat": False,
    "agente_orders": False,
    "agente_payments": False,
    "agente_multimodal": False,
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
    {"key": "store_assistant", "label": "Asesor en Tienda (Venta Asistida)", "desc": "Multi-carrito en piso de venta, escáner continuo y pase a caja con código de barras"},
]

AGENTE_MODULE_LABELS: List[Dict[str, str]] = [
    {"key": "agente_enabled", "label": "Acceso SOS Agente (Core)", "desc": "Habilita el panel, bandeja multiagente, CRM Kanban y motor IA"},
    {"key": "agente_whatsapp", "label": "WhatsApp Cloud API", "desc": "Atención entrante y mensajería oficial por WhatsApp"},
    {"key": "agente_campaigns", "label": "Campañas y Marketing WhatsApp", "desc": "Inicio proactivo de conversaciones y envíos masivos con plantillas Meta"},
    {"key": "agente_social", "label": "Instagram DM y Messenger", "desc": "Atención omnicanal en redes sociales de Meta"},
    {"key": "agente_webchat", "label": "Webchat Embebible", "desc": "Widget ligero de chat IA para el sitio web del cliente"},
    {"key": "agente_orders", "label": "Toma de Pedidos y Odoo/Shopify", "desc": "Catálogo, carrito conversacional y sincronización de órdenes"},
    {"key": "agente_payments", "label": "Pagos y Comprobantes IA", "desc": "Links Wompi/Stripe y lectura IA de comprobantes de transferencia"},
    {"key": "agente_multimodal", "label": "IA Multimodal (Audio y Visión)", "desc": "Comprensión de notas de voz e imágenes enviadas por clientes"},
]

DEFAULT_BRANDING: Dict[str, str] = {
    "app_title": "SOS Comercial",
    "primary_color": "#E17726",
    "secondary_color": "#51344D",
    "logo_url": "",
}


def _db_path() -> str:
    return os.environ.get("SOS_COMERCIAL_DB_PATH", "/app/data/sos_comercial_licenses.db")


def _apk_dir() -> str:
    path = os.environ.get("SOS_COMERCIAL_APK_DIR", "/app/data/apks")
    os.makedirs(path, exist_ok=True)
    return path


def _public_base_url(request: Request) -> str:
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "https").split(",")[0].strip()
    host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc).split(",")[0].strip()
    return f"{proto}://{host}".rstrip("/")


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
                ai_monthly_credits INTEGER NOT NULL DEFAULT 2000,
                odoo_base_url TEXT NOT NULL DEFAULT '',
                odoo_database TEXT NOT NULL DEFAULT '',
                odoo_version TEXT NOT NULL DEFAULT '15.0',
                modules_json TEXT NOT NULL,
                branding_json TEXT NOT NULL,
                notes TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(sos_comercial_licenses)").fetchall()
        }
        if "ai_monthly_credits" not in cols:
            conn.execute(
                "ALTER TABLE sos_comercial_licenses ADD COLUMN ai_monthly_credits INTEGER NOT NULL DEFAULT 2000"
            )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sos_comercial_releases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                version_name TEXT NOT NULL,
                build_number INTEGER NOT NULL UNIQUE,
                min_supported_build INTEGER NOT NULL DEFAULT 1,
                force_update INTEGER NOT NULL DEFAULT 0,
                changelog TEXT NOT NULL DEFAULT '',
                filename TEXT NOT NULL,
                file_size INTEGER NOT NULL DEFAULT 0,
                sha256 TEXT NOT NULL,
                created_at TEXT NOT NULL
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
        "ai_monthly_credits": row["ai_monthly_credits"] if "ai_monthly_credits" in row.keys() else 2000,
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

    modules = _normalize_modules(body.get("modules"))
    agente_only = bool(modules.get("agente_enabled"))

    odoo_base_url = str(body.get("odoo_base_url") or "").strip().rstrip("/")
    if odoo_base_url:
        if not odoo_base_url.startswith(("http://", "https://")):
            raise HTTPException(
                status_code=400,
                detail="La URL de Odoo debe iniciar con http:// o https://.",
            )
    elif not agente_only:
        raise HTTPException(
            status_code=400,
            detail="La URL de Odoo es obligatoria cuando no es una licencia exclusiva de SOS Agente.",
        )

    odoo_database = str(body.get("odoo_database") or "").strip()
    if not odoo_database and not agente_only:
        raise HTTPException(status_code=400, detail="El nombre de la base de datos Odoo es obligatorio.")

    status = str(body.get("status") or "active").strip().lower()
    if status not in ("active", "suspended"):
        status = "active"

    odoo_version = str(body.get("odoo_version") or "18.0").strip()
    if odoo_version not in ("15.0", "16.0", "17.0", "18.0", "19.0"):
        odoo_version = "18.0"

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

    try:
        ai_monthly_credits = max(0, min(5_000_000, int(body.get("ai_monthly_credits", 2000))))
    except (TypeError, ValueError):
        ai_monthly_credits = 2000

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
        "ai_monthly_credits": ai_monthly_credits,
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
            "agente_module_labels": AGENTE_MODULE_LABELS,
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
                    offline_grace_days, max_users, ai_monthly_credits, odoo_base_url, odoo_database,
                    odoo_version, modules_json, branding_json, notes, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data["company_code"],
                    data["company_name"],
                    data["status"],
                    data["plan_name"],
                    data["expires_at"],
                    data["offline_grace_days"],
                    data["max_users"],
                    data["ai_monthly_credits"],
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
                    expires_at = ?, offline_grace_days = ?, max_users = ?, ai_monthly_credits = ?,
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
                    data["ai_monthly_credits"],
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
        "ai_monthly_credits": lic["ai_monthly_credits"],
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
    signed_data["app_update"] = _get_latest_release(_public_base_url(request))

    return JSONResponse({"ok": True, "data": signed_data, "meta": {}, "error": None})


# ==================== DISTRIBUCIÓN APK Y AUTO-ACTUALIZACIÓN (OTA) ====================

def _release_row_to_dict(row: sqlite3.Row, base_url: str) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "version_name": row["version_name"],
        "build_number": row["build_number"],
        "min_supported_build": row["min_supported_build"],
        "force_update": bool(row["force_update"]),
        "changelog": row["changelog"] or "",
        "filename": row["filename"],
        "file_size": row["file_size"],
        "sha256": row["sha256"],
        "apk_url": f"{base_url}/api/sos-comercial/download/{row['filename']}",
        "latest_url": f"{base_url}/api/sos-comercial/download/latest.apk",
        "created_at": row["created_at"],
    }


def _get_latest_release(base_url: str) -> Optional[Dict[str, Any]]:
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM sos_comercial_releases ORDER BY build_number DESC, id DESC LIMIT 1"
        ).fetchone()
    if not row:
        return None
    return _release_row_to_dict(row, base_url)


@router.get("/api/sos-comercial/version")
async def public_latest_version(request: Request):
    """Devuelve metadatos de la última versión APK publicada para verificación OTA."""
    rel = _get_latest_release(_public_base_url(request))
    return JSONResponse({"ok": True, "data": rel, "meta": {}, "error": None})


@router.get("/sos-comercial/descargar", response_class=HTMLResponse)
async def public_download_page(request: Request):
    """Página pública de descarga del APK de SOS Comercial con código QR."""
    base_url = _public_base_url(request)
    rel = _get_latest_release(base_url)
    return templates.TemplateResponse(
        "sos_comercial_download.html",
        {
            "request": request,
            "release": rel,
            "download_url": f"{base_url}/api/sos-comercial/download/latest.apk",
            "page_url": f"{base_url}/sos-comercial/descargar",
        },
    )


@router.get("/api/sos-comercial/download/latest.apk")
async def download_latest_apk(request: Request):
    """Descarga directa del último APK publicado."""
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM sos_comercial_releases ORDER BY build_number DESC, id DESC LIMIT 1"
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Aún no hay una versión APK publicada.")
    apk_path = os.path.join(_apk_dir(), os.path.basename(row["filename"]))
    if not os.path.isfile(apk_path):
        raise HTTPException(status_code=404, detail="Archivo APK no encontrado en el servidor.")
    return FileResponse(
        apk_path,
        media_type="application/vnd.android.package-archive",
        filename=f"sos-comercial-v{row['version_name']}.apk",
    )


@router.get("/api/sos-comercial/download/{filename}")
async def download_specific_apk(filename: str):
    """Descarga directa de un archivo APK específico."""
    safe_name = os.path.basename(filename)
    if not safe_name.lower().endswith(".apk") or safe_name != filename:
        raise HTTPException(status_code=400, detail="Nombre de archivo inválido.")
    apk_path = os.path.join(_apk_dir(), safe_name)
    if not os.path.isfile(apk_path):
        raise HTTPException(status_code=404, detail="Archivo APK no encontrado.")
    return FileResponse(
        apk_path,
        media_type="application/vnd.android.package-archive",
        filename=safe_name,
    )


@router.get("/api/sos-comercial/admin/releases")
async def admin_list_releases(request: Request):
    if not _is_panel_admin(request):
        raise HTTPException(status_code=401, detail="No autorizado")
    base_url = _public_base_url(request)
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM sos_comercial_releases ORDER BY build_number DESC, id DESC"
        ).fetchall()
    return JSONResponse({"ok": True, "data": [_release_row_to_dict(r, base_url) for r in rows]})


@router.post("/api/sos-comercial/admin/releases")
async def admin_upload_release(
    request: Request,
    apk_file: UploadFile = File(...),
    version_name: str = Form(...),
    build_number: int = Form(...),
    min_supported_build: int = Form(1),
    force_update: bool = Form(False),
    changelog: str = Form(""),
):
    if not _is_panel_admin(request):
        raise HTTPException(status_code=401, detail="No autorizado")

    v_name = re.sub(r"[^0-9A-Za-z._-]", "", (version_name or "").strip())[:32]
    if not v_name:
        raise HTTPException(status_code=400, detail="Versión inválida (ej: 2.0.1).")
    if build_number < 1:
        raise HTTPException(status_code=400, detail="El número de build debe ser >= 1.")
    if not (apk_file.filename or "").lower().endswith(".apk"):
        raise HTTPException(status_code=400, detail="El archivo debe tener extensión .apk.")

    safe_filename = f"sos-comercial-{v_name}-b{build_number}.apk"
    dest_path = os.path.join(_apk_dir(), safe_filename)

    hasher = hashlib.sha256()
    total_size = 0
    with open(dest_path, "wb") as out_f:
        while True:
            chunk = await apk_file.read(1024 * 1024)
            if not chunk:
                break
            out_f.write(chunk)
            hasher.update(chunk)
            total_size += len(chunk)

    sha256_hex = hasher.hexdigest()
    now = _now_utc_iso()

    try:
        with _get_conn() as conn:
            cur = conn.execute(
                """
                INSERT INTO sos_comercial_releases (
                    version_name, build_number, min_supported_build, force_update,
                    changelog, filename, file_size, sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    v_name,
                    int(build_number),
                    max(1, int(min_supported_build)),
                    1 if force_update else 0,
                    (changelog or "").strip()[:2000],
                    safe_filename,
                    total_size,
                    sha256_hex,
                    now,
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM sos_comercial_releases WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
    except sqlite3.IntegrityError:
        if os.path.exists(dest_path):
            os.remove(dest_path)
        raise HTTPException(
            status_code=409,
            detail=f"Ya existe una versión publicada con el build #{build_number}.",
        )

    return JSONResponse(
        {"ok": True, "data": _release_row_to_dict(row, _public_base_url(request))},
        status_code=201,
    )


@router.delete("/api/sos-comercial/admin/releases/{release_id}")
async def admin_delete_release(request: Request, release_id: int):
    if not _is_panel_admin(request):
        raise HTTPException(status_code=401, detail="No autorizado")
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT filename FROM sos_comercial_releases WHERE id = ?", (release_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Versión no encontrada.")
        conn.execute("DELETE FROM sos_comercial_releases WHERE id = ?", (release_id,))
        conn.commit()
    apk_path = os.path.join(_apk_dir(), os.path.basename(row["filename"]))
    if os.path.isfile(apk_path):
        try:
            os.remove(apk_path)
        except OSError:
            pass
    return JSONResponse({"ok": True, "message": "Versión eliminada."})
