"""Rutas API para administración y telemetría de CrowdSec."""
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

import audit
import crowdsec_client
import rbac
import threat_guard

router = APIRouter()


@router.get("/api/crowdsec/overview")
def crowdsec_overview(request: Request):
    rbac.require_admin(request)
    return JSONResponse(crowdsec_client.get_crowdsec_overview())


@router.post("/api/crowdsec/decisions/add")
async def crowdsec_add_decision(request: Request):
    rbac.require_admin(request)
    data = await request.json()
    raw_ip = str(data.get("ip") or "").strip()
    duration = str(data.get("duration") or "4h").strip()
    reason = str(data.get("reason") or "Bloqueo manual desde Panel").strip()

    if threat_guard.is_ip_exempt(raw_ip):
        return JSONResponse(
            {"ok": False, "message": f"La IP {raw_ip} está protegida (red privada, propio servidor o Lista Blanca)."},
            status_code=400,
        )

    ok, msg = crowdsec_client.add_decision(raw_ip, duration=duration, reason=reason)
    audit.log_event(request, "crowdsec.ban", target=raw_ip, status="ok" if ok else "error", detail=f"{duration} • {msg}")
    return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)


@router.post("/api/crowdsec/decisions/delete")
async def crowdsec_delete_decision(request: Request):
    rbac.require_admin(request)
    data = await request.json()
    raw_ip = str(data.get("ip") or "").strip()
    ok, msg = crowdsec_client.remove_decision(raw_ip)
    audit.log_event(request, "crowdsec.unban", target=raw_ip, status="ok" if ok else "error", detail=msg)
    return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)
