"""Rutas API para Fase 5: Inspector Antivirus de Filestore (YARA-X + Cuarentena) y Cumplimiento Normativo."""
import hmac
import json
import os
import threading
import time

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from starlette.concurrency import run_in_threadpool

import audit
import compliance
import filestore_scanner
import health_monitor
import rbac
import security_auth
import security_scanner
import storage

router = APIRouter()

PANEL_ADMIN_PASSWORD = os.environ.get("PANEL_ADMIN_PASSWORD", "admin")


def _require_auth(request: Request) -> None:
    rbac.require_admin(request)


def _verify_master_key(request: Request, supplied_pw: str, action_name: str) -> None:
    ip = audit.get_client_ip(request)
    wait_s = security_auth.check_login_rate_limit(ip)
    if wait_s:
        raise HTTPException(status_code=429, detail=f"Demasiados intentos. Espere {wait_s} s.")
    if not hmac.compare_digest(str(supplied_pw or ""), PANEL_ADMIN_PASSWORD):
        security_auth.record_login_failure(ip)
        audit.log_event(request, action_name, target="compliance_av", status="denied", detail="Clave maestra incorrecta")
        raise HTTPException(status_code=403, detail="Clave maestra del panel incorrecta.")
    security_auth.clear_login_failures(ip)


@router.get("/api/compliance/overview")
def compliance_overview(request: Request):
    user = rbac.require_permission(request, "can_generate_certificate")
    is_admin = user.get("role") == rbac.ROLE_SUPERADMIN
    cid = None if is_admin else user.get("client_id")
    matrix = compliance.evaluate_compliance_matrix(client_id=cid)
    if not is_admin:
        return JSONResponse({
            "ok": True,
            "matrix": matrix,
            "filestore": {"is_scanning": False, "last_scan": None, "findings": []},
        })
    last_scan = storage.get_last_filestore_scan()
    findings = storage.list_filestore_findings()
    return JSONResponse({
        "ok": True,
        "matrix": matrix,
        "filestore": {
            "is_scanning": filestore_scanner._scan_lock.locked(),
            "last_scan": last_scan,
            "findings": findings,
        },
    })


@router.post("/api/compliance/rescan")
async def rescan_compliance_now(request: Request):
    """Ejecuta un re-escaneo completo (Uptime + SSL + Seguridad/DNS) y re-evalúa la matriz de cumplimiento en vivo."""
    _require_auth(request)

    def _run_full_eval():
        health_monitor.run_uptime_checks(force_refresh=True)
        health_monitor.run_ssl_checks()
        sec_results = security_scanner.run_all_security_scans()
        matrix = compliance.evaluate_compliance_matrix(client_id=None)
        return len(sec_results), matrix

    scanned_count, matrix = await run_in_threadpool(_run_full_eval)
    audit.log_event(
        request,
        "compliance.rescan",
        target="all_domains",
        status="ok",
        detail=f"Re-escaneo bajo demanda ({scanned_count} dominios) • Puntaje global={matrix['global_score_pct']}%",
    )
    return JSONResponse({
        "ok": True,
        "scanned_domains": scanned_count,
        "matrix": matrix,
        "message": f"Cumplimiento actualizado en vivo ({scanned_count} dominios • Puntaje global: {matrix['global_score_pct']}%).",
    })


@router.get("/api/compliance/report")
def export_compliance_report(request: Request, fmt: str = "html", framework: str = "", client_id: int = 0):
    user = rbac.require_permission(request, "can_generate_certificate")
    is_admin = user.get("role") == rbac.ROLE_SUPERADMIN
    target_cid = (client_id if client_id > 0 else None) if is_admin else user.get("client_id")
    matrix = compliance.evaluate_compliance_matrix(client_id=target_cid)
    audit.log_event(
        request,
        "compliance.report_exported",
        target=f"client:{target_cid}" if target_cid else (framework or "all_frameworks"),
        status="ok",
        detail=f"Formato={fmt} • Puntaje={matrix['global_score_pct']}% • SHA256={matrix['evidence_sha256'][:12]}",
    )
    if fmt == "json":
        raw = json.dumps(matrix, indent=2, ensure_ascii=False)
        fname = f"certificado_seguridad_cliente_{target_cid}_{int(time.time())}.json" if target_cid else f"sos_cumplimiento_{int(time.time())}.json"
        return Response(
            content=raw,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )

    html_doc = compliance.render_printable_compliance_html(matrix, framework_filter=framework)
    return HTMLResponse(content=html_doc)


@router.post("/api/filestore/scan")
async def trigger_filestore_scan(request: Request):
    _require_auth(request)
    try:
        data = await request.json()
    except Exception:
        data = {}
    days = int((data or {}).get("max_age_days") or 0)

    if filestore_scanner._scan_lock.locked():
        return JSONResponse({"ok": False, "message": "Ya hay un escaneo de Filestore en curso."}, status_code=409)

    threading.Thread(
        target=filestore_scanner.scan_all_filestores,
        kwargs={"max_age_days": days},
        name="sos-filestore-av",
        daemon=True,
    ).start()

    audit.log_event(
        request,
        "filestore.scan_started",
        target="all_filestores",
        status="ok",
        detail=f"Alcance: {'últimos ' + str(days) + ' días' if days > 0 else 'escaneo profundo completo'}",
    )
    return JSONResponse({
        "ok": True,
        "message": "Escaneo antimalware YARA-X iniciado en segundo plano.",
    })


@router.post("/api/filestore/findings/{finding_id}/quarantine")
async def quarantine_filestore_item(request: Request, finding_id: int):
    _require_auth(request)
    data = await request.json()
    _verify_master_key(request, data.get("admin_password", ""), "filestore.quarantine")

    ok, msg = filestore_scanner.quarantine_finding(finding_id)
    audit.log_event(request, "filestore.quarantine", target=f"finding:{finding_id}", status="ok" if ok else "error", detail=msg)
    return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)


@router.post("/api/filestore/findings/{finding_id}/restore")
async def restore_filestore_item(request: Request, finding_id: int):
    _require_auth(request)
    data = await request.json()
    _verify_master_key(request, data.get("admin_password", ""), "filestore.restore")

    ok, msg = filestore_scanner.restore_quarantined_finding(finding_id)
    audit.log_event(request, "filestore.restore", target=f"finding:{finding_id}", status="ok" if ok else "error", detail=msg)
    return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)
