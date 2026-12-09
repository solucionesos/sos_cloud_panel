"""Rutas API para Postura del Host (Puertos Expuestos, Auditoría/Auto-Fix SSH y CVEs/Auto-Fix Trivy)."""
import hmac
import os
import threading

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

import audit
import host_hardening
import rbac
import security_auth

router = APIRouter()
PANEL_ADMIN_PASSWORD = os.environ.get("PANEL_ADMIN_PASSWORD", "admin")


def _verify_master_key(request: Request, supplied_pw: str, action_name: str) -> None:
    ip = audit.get_client_ip(request)
    wait_s = security_auth.check_login_rate_limit(ip)
    if wait_s:
        raise HTTPException(status_code=429, detail=f"Demasiados intentos. Espere {wait_s} s.")
    if not hmac.compare_digest(str(supplied_pw or ""), PANEL_ADMIN_PASSWORD):
        security_auth.record_login_failure(ip)
        audit.log_event(request, action_name, target="hardening", status="denied", detail="Clave maestra incorrecta")
        raise HTTPException(status_code=403, detail="Clave maestra del panel incorrecta.")
    security_auth.clear_login_failures(ip)


@router.get("/api/hardening/overview")
def hardening_overview(request: Request):
    rbac.require_admin(request)
    return JSONResponse({
        "ok": True,
        "ports": host_hardening.scan_exposed_ports(),
        "ssh": host_hardening.audit_ssh_config(),
        "trivy": {
            "available": host_hardening.is_trivy_available(),
            "scanning": host_hardening._trivy_lock.locked(),
            "last_scan": host_hardening.get_cached_trivy_scan(),
            "running_targets": host_hardening.list_running_scan_targets(),
        },
        "autofix": host_hardening.get_autofix_status(),
    })


@router.post("/api/hardening/trivy/scan")
async def trigger_trivy_scan(request: Request):
    rbac.require_admin(request)
    if not host_hardening.is_trivy_available():
        return JSONResponse({"ok": False, "message": "Trivy no está instalado en este contenedor."}, status_code=400)
    if host_hardening._trivy_lock.locked():
        return JSONResponse({"ok": False, "message": "Ya hay un escaneo Trivy en ejecución."}, status_code=409)

    try:
        body = await request.json()
    except Exception:
        body = {}
    target = str((body or {}).get("target") or "").strip() if isinstance(body, dict) else ""

    if target:
        threading.Thread(target=host_hardening.run_trivy_scan_single, args=(target,), name="sos-trivy-single", daemon=True).start()
        audit.log_event(request, "hardening.trivy_scan_single", target=target, status="ok", detail="Escaneo individual iniciado en segundo plano")
        return JSONResponse({"ok": True, "message": f"Escaneo Trivy iniciado solo para '{target}'. Actualice en 10–30 s."})

    threading.Thread(target=host_hardening.run_trivy_scan, name="sos-trivy-scan", daemon=True).start()
    audit.log_event(request, "hardening.trivy_scan", target="docker_images", status="ok", detail="Escaneo de CVEs iniciado en segundo plano")
    return JSONResponse({"ok": True, "message": "Escaneo completo de vulnerabilidades (Trivy) iniciado en segundo plano. Actualice en 30–90 s."})


@router.post("/api/hardening/trivy/autofix")
async def trigger_image_autofix(request: Request):
    rbac.require_admin(request)
    data = await request.json()
    _verify_master_key(request, data.get("admin_password", ""), "hardening.image_autofix")
    image = str(data.get("image") or "").strip()
    if not image:
        return JSONResponse({"ok": False, "message": "Imagen Docker requerida."}, status_code=400)
    if host_hardening._autofix_lock.locked():
        return JSONResponse({"ok": False, "message": "Ya hay un Auto-Fix en ejecución. Espere a que finalice."}, status_code=409)

    threading.Thread(target=host_hardening.run_image_autofix, args=(image,), name="sos-image-autofix", daemon=True).start()
    audit.log_event(request, "hardening.image_autofix", target=image, status="ok", detail="Auto-Fix de imagen iniciado en segundo plano")
    return JSONResponse({"ok": True, "message": f"Auto-Fix iniciado para '{image}'. Se reconstruirá/actualizará y se re-escaneará con Trivy."})


@router.post("/api/hardening/ssh/autofix")
async def trigger_ssh_autofix(request: Request):
    rbac.require_admin(request)
    data = await request.json()
    _verify_master_key(request, data.get("admin_password", ""), "hardening.ssh_autofix")
    disable_pw = bool(data.get("disable_password_auth"))
    ok, msg = host_hardening.apply_ssh_hardening(disable_password_auth=disable_pw)
    audit.log_event(request, "hardening.ssh_autofix", target="sshd", status="ok" if ok else "error", detail=msg)
    return JSONResponse({"ok": ok, "message": msg, "ssh": host_hardening.audit_ssh_config()}, status_code=200 if ok else 400)
