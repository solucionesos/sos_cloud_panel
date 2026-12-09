"""Rutas API para Postura del Host (Puertos Expuestos, Auditoría SSH y CVEs con Trivy)."""
import threading

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

import audit
import host_hardening
import rbac

router = APIRouter()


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
        },
    })


@router.post("/api/hardening/trivy/scan")
def trigger_trivy_scan(request: Request):
    rbac.require_admin(request)
    if not host_hardening.is_trivy_available():
        return JSONResponse({"ok": False, "message": "Trivy no está instalado en este contenedor."}, status_code=400)
    if host_hardening._trivy_lock.locked():
        return JSONResponse({"ok": False, "message": "Ya hay un escaneo Trivy en ejecución."}, status_code=409)

    threading.Thread(target=host_hardening.run_trivy_scan, name="sos-trivy-scan", daemon=True).start()
    audit.log_event(request, "hardening.trivy_scan", target="docker_images", status="ok", detail="Escaneo de CVEs iniciado en segundo plano")
    return JSONResponse({"ok": True, "message": "Escaneo de vulnerabilidades (Trivy) iniciado en segundo plano. Actualice en 30–60 s."})
