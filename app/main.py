import asyncio
from contextlib import asynccontextmanager
import hashlib
import hmac
import os
import secrets
import time
from urllib.parse import urlencode, urlparse

import docker
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from itsdangerous import URLSafeTimedSerializer

import audit
import branding
from discovery import (
    discover_odoo_containers,
    discover_odoo_databases,
    get_containers_stats,
    parse_nginx_domain_mapping,
)
from monitoring import get_system_metrics
import rbac
import scheduler
import security_auth
import storage


@asynccontextmanager
async def lifespan(_app: FastAPI):
    pw = (os.environ.get("PANEL_ADMIN_PASSWORD") or "").strip()
    if (not pw or pw == "admin") and os.environ.get("ALLOW_WEAK_PASSWORD", "").lower() != "true":
        raise RuntimeError(
            "ARRANQUE BLOQUEADO (fail-closed): Configure una PANEL_ADMIN_PASSWORD segura en .env antes de iniciar."
        )
    storage.init_db()
    storage.recover_interrupted_backup_runs()
    scheduler.start_scheduler()
    loyalty_stop_event = asyncio.Event()
    loyalty_worker_task = None
    if os.environ.get("ENABLE_SOS_LOYALTY", "false").strip().lower() == "true":
        from sos_loyalty_db import init_loyalty_db
        from sos_loyalty_service import loyalty_background_worker

        init_loyalty_db()
        loyalty_worker_task = asyncio.create_task(loyalty_background_worker(loyalty_stop_event))
    try:
        yield
    finally:
        if loyalty_worker_task is not None:
            loyalty_stop_event.set()
            loyalty_worker_task.cancel()
            try:
                await loyalty_worker_task
            except asyncio.CancelledError:
                pass
            from sos_loyalty_db import close_loyalty_db

            close_loyalty_db()
        scheduler.stop_scheduler()


app = FastAPI(title="SOS Cloud Control Panel - Odoo.sh Style", lifespan=lifespan)


def _is_https_request(request: Request) -> bool:
    if os.environ.get("COOKIE_SECURE", "").strip().lower() == "false":
        return False
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "").split(",")[0].strip().lower()
    return proto == "https"


@app.middleware("http")
async def security_hardening_middleware(request: Request, call_next):
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = (request.headers.get("origin") or "").strip()
        if origin and origin != "null":
            req_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip().lower()
            orig_host = (urlparse(origin).netloc or "").strip().lower()
            if req_host and orig_host and orig_host != req_host:
                return JSONResponse({"ok": False, "detail": "Solicitud bloqueada por política CSRF (Origin inválido)."}, status_code=403)

    response = await call_next(request)
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=(), payment=()")
    if _is_https_request(request):
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response

from danger import router as admin_actions_router  # noqa: E402
from backups import router as backups_router  # noqa: E402
import backup_routes  # noqa: E402
import clients_routes  # noqa: E402
import compliance_routes  # noqa: E402
import crowdsec_routes  # noqa: E402
import guard_routes  # noqa: E402
import hardening_routes  # noqa: E402
import health_routes  # noqa: E402
import remediation_routes  # noqa: E402
import service_suspension  # noqa: E402

app.include_router(admin_actions_router)
app.include_router(backups_router)
app.include_router(backup_routes.router)
app.include_router(clients_routes.router)
app.include_router(compliance_routes.router)
app.include_router(crowdsec_routes.router)
app.include_router(guard_routes.router)
app.include_router(hardening_routes.router)
app.include_router(security_auth.router)
app.include_router(health_routes.router)
app.include_router(remediation_routes.router)
app.include_router(service_suspension.router)

ENABLE_SOS_COMERCIAL_LICENSING = (
    os.environ.get("ENABLE_SOS_COMERCIAL_LICENSING", "false").strip().lower() == "true"
)
if ENABLE_SOS_COMERCIAL_LICENSING:
    import sos_comercial_licensing  # noqa: E402
    import sosia_licensing  # noqa: E402

    app.include_router(sos_comercial_licensing.router)
    app.include_router(sosia_licensing.router)

ENABLE_SOS_LOYALTY = (
    os.environ.get("ENABLE_SOS_LOYALTY", "false").strip().lower() == "true"
)
if ENABLE_SOS_LOYALTY:
    import sos_loyalty  # noqa: E402

    app.include_router(sos_loyalty.router)

if os.path.isdir("static"):
    app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

BRAND = branding.get_brand_config()
PANEL_ADMIN_USER = os.environ.get("PANEL_ADMIN_USER", "admin")
PANEL_ADMIN_PASSWORD = os.environ.get("PANEL_ADMIN_PASSWORD", "admin")
PANEL_SESSION_SECRET = os.environ.get("PANEL_SESSION_SECRET", secrets.token_hex(32))
SOS_SSO_SECRET = os.environ.get("SOS_SSO_SECRET", "")
PANEL_DOMAIN = BRAND["panel_domain"]
BRAND_NAME = BRAND["name"]

templates.env.globals["brand"] = BRAND
templates.env.globals["panel_domain"] = PANEL_DOMAIN
templates.env.globals["brand_name"] = BRAND_NAME

serializer = URLSafeTimedSerializer(PANEL_SESSION_SECRET)
SESSION_COOKIE_NAME = "sos_cloud_session"


def is_authenticated(request: Request) -> bool:
    return security_auth.verify_session_request(request, serializer, SESSION_COOKIE_NAME)


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    if is_authenticated(request):
        return RedirectResponse(url="/", status_code=302)
    return templates.TemplateResponse("login.html", {"request": request, "error": None, "step": "credentials"})


@app.post("/login", response_class=HTMLResponse)
async def login_submit(request: Request, username: str = Form(...), password: str = Form(...)):
    ip = audit.get_client_ip(request)
    wait_s = security_auth.check_login_rate_limit(ip)
    if wait_s:
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": f"Demasiados intentos fallidos. Intente de nuevo en {wait_s} segundos.", "step": "credentials"},
            status_code=429,
        )

    clean_user = username.strip()
    auth_user = security_auth.authenticate_credentials(clean_user, password)
    if not auth_user:
        security_auth.record_login_failure(ip)
        audit.log_event(
            request,
            "auth.login",
            target=clean_user or "unknown",
            status="failed",
            detail="Credenciales inválidas o usuario/cliente inactivo",
            username=clean_user or "unknown",
        )
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": "Credenciales inválidas. Verifique usuario y contraseña.", "step": "credentials"},
            status_code=401,
        )

    if auth_user.get("totp_enabled"):
        preauth_token = security_auth.create_preauth_token(
            serializer,
            str(auth_user["username"]),
            ip,
            user_id=auth_user.get("id"),
            role=str(auth_user["role"]),
            client_id=auth_user.get("client_id"),
        )
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": None, "step": "2fa", "preauth_token": preauth_token},
        )

    security_auth.clear_login_failures(ip)
    token, _sid = security_auth.issue_session_cookie_token(
        serializer,
        request,
        str(auth_user["username"]),
        user_id=auth_user.get("id"),
        role=str(auth_user["role"]),
        client_id=auth_user.get("client_id"),
    )
    audit.log_event(
        request,
        "auth.login",
        target=str(auth_user["username"]),
        status="ok",
        detail=f"Sesión iniciada ({auth_user['role']})",
        username=str(auth_user["username"]),
    )
    response = RedirectResponse(url="/", status_code=302)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=_is_https_request(request),
        max_age=86400 * 7,
        samesite="lax",
    )
    return response


@app.post("/login/2fa", response_class=HTMLResponse)
async def login_2fa_submit(request: Request, preauth_token: str = Form(...), totp_code: str = Form(...)):
    ip = audit.get_client_ip(request)
    wait_s = security_auth.check_login_rate_limit(ip)
    if wait_s:
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": f"Demasiados intentos. Intente en {wait_s} segundos.", "step": "credentials"},
            status_code=429,
        )

    pre = security_auth.verify_preauth_token_payload(serializer, preauth_token, ip)
    if not pre:
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": "La ventana de verificación expiró. Ingrese sus credenciales nuevamente.", "step": "credentials"},
            status_code=401,
        )

    verified_user = str(pre["user"])
    uid = pre.get("uid")
    role = str(pre.get("role") or rbac.ROLE_SUPERADMIN)
    cid = pre.get("cid")

    ok_2fa, method = security_auth.verify_2fa_code(totp_code, user_id=uid)
    if not ok_2fa:
        security_auth.record_login_failure(ip)
        audit.log_event(request, "auth.login_2fa", target=verified_user, status="failed", detail="Código 2FA inválido", username=verified_user)
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": "Código 2FA o de respaldo inválido.", "step": "2fa", "preauth_token": preauth_token},
            status_code=401,
        )

    security_auth.clear_login_failures(ip)
    token, _sid = security_auth.issue_session_cookie_token(
        serializer,
        request,
        verified_user,
        user_id=uid,
        role=role,
        client_id=cid,
    )
    audit.log_event(
        request,
        "auth.login",
        target=verified_user,
        status="ok",
        detail=f"Sesión iniciada con 2FA ({'código de respaldo' if method == 'backup' else 'TOTP'} • {role})",
        username=verified_user,
    )
    response = RedirectResponse(url="/", status_code=302)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=_is_https_request(request),
        max_age=86400 * 7,
        samesite="lax",
    )
    return response


@app.get("/logout")
async def logout(request: Request):
    if is_authenticated(request):
        sid = getattr(request.state, "sid", "")
        if sid:
            storage.revoke_session(sid)
        audit.log_event(request, "auth.logout", target=getattr(request.state, "username", PANEL_ADMIN_USER), status="ok", detail="Cierre manual de sesión")
    response = RedirectResponse(url="/login", status_code=302)
    response.delete_cookie(SESSION_COOKIE_NAME)
    return response


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    if not is_authenticated(request):
        return RedirectResponse(url="/login", status_code=302)
    user = getattr(request.state, "user", None) or {}
    if user.get("role") != rbac.ROLE_SUPERADMIN:
        return templates.TemplateResponse(
            "client_portal.html",
            {
                "request": request,
                "user": user,
            },
        )
    nginx_map = parse_nginx_domain_mapping()
    containers = discover_odoo_containers(nginx_map["port_to_domains"])
    databases = discover_odoo_databases(nginx_map["db_to_domain"])
    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "containers": containers,
            "databases": databases,
            "total_dbs": len(databases),
            "running_containers": sum(1 for c in containers if c.get("is_running")),
            "total_containers": len(containers),
            "totp_enabled": security_auth.is_totp_enabled(),
            "enable_sos_comercial_licensing": ENABLE_SOS_COMERCIAL_LICENSING,
            "enable_sos_loyalty": ENABLE_SOS_LOYALTY,
            "sos_comercial_module_labels": sos_comercial_licensing.MODULE_LABELS if ENABLE_SOS_COMERCIAL_LICENSING else [],
            "sos_agente_module_labels": sos_comercial_licensing.AGENTE_MODULE_LABELS if ENABLE_SOS_COMERCIAL_LICENSING else [],
            "sos_comercial_default_branding": sos_comercial_licensing.DEFAULT_BRANDING if ENABLE_SOS_COMERCIAL_LICENSING else {},
            "suspended_services": service_suspension.get_suspensions_map(),
        },
    )


@app.get("/go/sso")
async def go_sso(request: Request, db: str, base_url: str, uid: int = 2):
    # SSO 1-Clic estrictamente bloqueado para clientes (solo superadmin)
    rbac.require_admin(request)
    if not SOS_SSO_SECRET:
        raise HTTPException(status_code=500, detail="SOS_SSO_SECRET no está configurado.")
    ts = int(time.time())
    nonce = secrets.token_hex(8)
    payload = f"{db}:{uid}:{ts}:{nonce}"
    sig = hmac.new(SOS_SSO_SECRET.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    clean_base = base_url.strip().rstrip("/")
    params = urlencode({"db": db, "uid": uid, "ts": ts, "nonce": nonce, "sig": sig})
    audit.log_event(request, "sso.login", target=db, status="ok", detail=f"UID={uid} • {clean_base}")
    return RedirectResponse(url=f"{clean_base}/sso/login?{params}", status_code=302)


@app.post("/api/containers/{container_name}/restart")
async def restart_container(request: Request, container_name: str):
    rbac.require_admin(request)
    try:
        client = docker.from_env()
        container = client.containers.get(container_name)
        container.restart(timeout=10)
        audit.log_event(request, "container.restart", target=container_name, status="ok")
        return JSONResponse({"ok": True, "message": f"Contenedor '{container_name}' reiniciado correctamente."})
    except Exception as e:
        audit.log_event(request, "container.restart", target=container_name, status="error", detail=str(e))
        return JSONResponse({"ok": False, "message": str(e)}, status_code=500)


@app.get("/api/containers/{container_name}/logs")
async def container_logs(request: Request, container_name: str, tail: int = 120):
    rbac.require_admin(request)
    try:
        client = docker.from_env()
        container = client.containers.get(container_name)
        raw_logs = container.logs(tail=tail, timestamps=True).decode("utf-8", errors="replace")
        return JSONResponse({"ok": True, "container": container_name, "logs": raw_logs})
    except Exception as e:
        return JSONResponse({"ok": False, "message": str(e)}, status_code=500)


@app.get("/api/monitoring")
def api_monitoring(request: Request, sort: str = "cpu", order: str = "desc", limit: int = 60):
    rbac.require_admin(request)
    if sort not in ("cpu", "memory", "io"):
        sort = "cpu"
    if order not in ("asc", "desc"):
        order = "desc"
    return JSONResponse(get_system_metrics(sort_by=sort, order=order, limit=limit))


@app.get("/api/containers/stats")
def api_containers_stats(request: Request):
    rbac.require_admin(request)
    return JSONResponse({"ok": True, "stats": get_containers_stats()})
