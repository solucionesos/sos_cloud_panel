"""Rutas API para Respaldos Programados, Verificados (Restore-Test), Cifrados (age) y Multi-Destino (Fase 3)."""
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import zipfile

import docker
from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse

import audit
import backup_manager
import backups as legacy_backups
import discovery
import rbac
import scheduler
import security_auth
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
        audit.log_event(request, action_name, target="backups", status="denied", detail="Clave maestra incorrecta")
        raise HTTPException(status_code=403, detail="Clave maestra del panel incorrecta.")
    security_auth.clear_login_failures(ip)


@router.get("/api/backups/overview")
def backups_overview(request: Request):
    _require_auth(request)
    policy = backup_manager.get_backup_policy(mask_secrets=True)
    summary = storage.get_backup_summary_30d()
    runs = storage.list_backup_runs(limit=60)
    for r in runs:
        try:
            r["destinations"] = json.loads(r.get("destinations_json") or "{}")
        except Exception:
            r["destinations"] = {}

    local_files = backup_manager.list_local_backup_files()
    local_total_mb = round(sum(f["size_mb"] for f in local_files), 2)
    remotes = backup_manager.list_rclone_remotes()

    dbs = [
        {"name": d["name"], "pg_container": d.get("pg_container") or ""}
        for d in discovery.discover_odoo_databases({})
        if d.get("name") and not str(d["name"]).startswith("Error") and not str(d["name"]).lower().startswith("tmp_")
    ]

    pg_instances = [
        inst.get("container_name") or inst.get("host") or ""
        for inst in discovery.discover_postgres_instances()
        if inst.get("container_name") or inst.get("host")
    ]

    try:
        odoo_containers = [
            c.get("name")
            for c in discovery.discover_odoo_containers({})
            if c.get("name") and c.get("status") == "running"
        ]
    except Exception:
        odoo_containers = []

    return JSONResponse({
        "ok": True,
        "summary": summary,
        "policy": policy,
        "rclone_remotes": remotes,
        "available_databases": dbs,
        "postgres_instances": pg_instances,
        "odoo_containers": odoo_containers,
        "runs": runs,
        "local_files": local_files,
        "local_total_mb": local_total_mb,
        "is_locked": backup_manager._run_lock.locked(),
        "restore_state": backup_manager.get_restore_state(),
    })


@router.post("/api/backups/config")
async def save_backups_config(request: Request):
    _require_auth(request)
    data = await request.json()
    _verify_master_key(request, data.get("admin_password", ""), "backups.config")

    cfg_in = data.get("policy") if isinstance(data.get("policy"), dict) else data
    try:
        saved = backup_manager.save_backup_policy(cfg_in)
    except ValueError as ve:
        return JSONResponse({"ok": False, "message": str(ve)}, status_code=400)

    scheduler.sync_backup_schedule_job()
    dests = [d for d in ("local", "rclone", "s3") if saved.get(f"{d}_enabled")]
    audit.log_event(
        request,
        "backups.policy_saved",
        target="schedule" if saved.get("schedule_enabled") else "manual",
        status="ok",
        detail=f"Destinos={','.join(dests) or 'ninguno'} • RestoreTest={saved.get('verify_restore')} • Cifrado={saved.get('encryption_enabled')}",
    )
    return JSONResponse({"ok": True, "policy": saved, "message": "Política de respaldos guardada correctamente."})


@router.post("/api/backups/age-keygen")
async def create_age_keys(request: Request):
    _require_auth(request)
    data = await request.json()
    _verify_master_key(request, data.get("admin_password", ""), "backups.age_keygen")

    kp = backup_manager.generate_age_keypair()
    audit.log_event(request, "backups.age_keygen", target="age", status="ok", detail=f"Pubkey: {kp['public_key'][:20]}...")
    return JSONResponse({"ok": True, **kp})


@router.post("/api/backups/test-destination")
async def test_backup_destination(request: Request):
    _require_auth(request)
    data = await request.json()
    dest_type = str(data.get("type") or "").strip().lower()
    ok, msg = backup_manager.test_destination_connection(dest_type)
    audit.log_event(request, "backups.test_dest", target=dest_type, status="ok" if ok else "error", detail=msg)
    return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)


@router.post("/api/backups/run")
async def run_managed_backup_now(request: Request):
    _require_auth(request)
    try:
        data = await request.json()
    except Exception:
        data = {}

    db_name = str((data or {}).get("db_name") or "").strip()
    pg_container = str((data or {}).get("pg_container") or "").strip()

    targets = [(db_name, pg_container)] if db_name else None
    started = backup_manager.trigger_async_backup(targets=targets, trigger_type="manual")
    if not started:
        return JSONResponse({"ok": False, "message": "Ya hay una tarea de respaldo ejecutándose en segundo plano."}, status_code=409)

    audit.log_event(
        request,
        "backups.run_triggered",
        target=db_name or "all_configured",
        status="ok",
        detail="Ejecución iniciada en segundo plano",
    )
    return JSONResponse({
        "ok": True,
        "message": f"Respaldo verificado iniciado en segundo plano ({db_name or 'todas las bases configuradas'}).",
    })


@router.get("/api/backups/local/{db_name}/{filename}")
def download_local_backup_file(request: Request, db_name: str, filename: str):
    rbac.require_db_access(request, db_name, perm_key="can_download_backups")
    safe_db = os.path.basename(db_name)
    safe_fn = os.path.basename(filename)
    if safe_db != db_name or safe_fn != filename or ".." in safe_fn:
        raise HTTPException(status_code=400, detail="Ruta inválida.")
    full_path = os.path.join(backup_manager.LOCAL_BACKUPS_ROOT, safe_db, safe_fn)
    if not os.path.isfile(full_path):
        raise HTTPException(status_code=404, detail="Archivo no encontrado.")
    audit.log_event(request, "backups.local_download", target=f"{safe_db}/{safe_fn}", status="ok")
    return FileResponse(path=full_path, media_type="application/octet-stream", filename=safe_fn)


@router.delete("/api/backups/local/{db_name}/{filename}")
async def delete_local_backup_file(request: Request, db_name: str, filename: str):
    _require_auth(request)
    data = await request.json()
    _verify_master_key(request, data.get("admin_password", ""), "backups.local_delete")

    safe_db = os.path.basename(db_name)
    safe_fn = os.path.basename(filename)
    full_path = os.path.join(backup_manager.LOCAL_BACKUPS_ROOT, safe_db, safe_fn)
    if not os.path.isfile(full_path):
        return JSONResponse({"ok": False, "message": "Archivo no encontrado."}, status_code=404)
    os.remove(full_path)
    mf = full_path + ".manifest.json"
    if os.path.isfile(mf):
        os.remove(mf)
    audit.log_event(request, "backups.local_delete", target=f"{safe_db}/{safe_fn}", status="ok")
    return JSONResponse({"ok": True, "message": f"Copia local '{safe_fn}' eliminada."})


@router.post("/api/backups/local/upload")
async def upload_local_backup_file(
    request: Request,
    file: UploadFile = File(...),
    db_name: str = Form(...),
    admin_password: str = Form(...),
    overwrite: bool = Form(False),
):
    _require_auth(request)
    _verify_master_key(request, admin_password, "backups.local_upload")

    clean_db = str(db_name or "").strip()
    if not legacy_backups.DB_NAME_RE.match(clean_db) or clean_db in legacy_backups.PROTECTED_DATABASES:
        raise HTTPException(status_code=400, detail="Nombre de base de datos/carpeta inválido o protegido.")

    clean_fn = backup_manager.sanitize_backup_filename(file.filename or "")
    if not clean_fn or not backup_manager.has_allowed_backup_extension(clean_fn):
        raise HTTPException(
            status_code=400,
            detail="Extensión no permitida. Use archivos .zip, .dump, .sql (o cifrados .age).",
        )

    dest_dir = os.path.join(backup_manager.LOCAL_BACKUPS_ROOT, clean_db)
    os.makedirs(dest_dir, exist_ok=True)

    final_fn = clean_fn
    final_path = os.path.join(dest_dir, final_fn)
    if os.path.exists(final_path) and not overwrite:
        stem, ext = backup_manager.split_backup_extension(clean_fn)
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M-%S")
        final_fn = f"{stem}_{ts}{ext}"
        final_path = os.path.join(dest_dir, final_fn)

    # Verificar que permanece dentro de LOCAL_BACKUPS_ROOT
    try:
        backup_manager.resolve_local_backup_path(clean_db, final_fn)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))

    part_path = final_path + ".part"
    hasher = hashlib.sha256()
    total_bytes = 0
    try:
        with open(part_path, "wb") as out_f:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                out_f.write(chunk)
                hasher.update(chunk)
                total_bytes += len(chunk)

        if total_bytes == 0:
            raise HTTPException(status_code=400, detail="El archivo subido está vacío.")

        if final_fn.lower().endswith(".zip") and not zipfile.is_zipfile(part_path):
            raise HTTPException(status_code=400, detail="El archivo .zip subido no es un ZIP válido o está corrupto.")

        os.replace(part_path, final_path)
        sha256_hex = hasher.hexdigest()
        backup_manager.write_uploaded_backup_manifest(clean_db, final_path, sha256_hex)
    except HTTPException:
        if os.path.exists(part_path):
            try:
                os.remove(part_path)
            except OSError:
                pass
        raise
    except Exception as exc:
        if os.path.exists(part_path):
            try:
                os.remove(part_path)
            except OSError:
                pass
        audit.log_event(request, "backups.local_upload", target=f"{clean_db}/{final_fn}", status="error", detail=str(exc))
        raise HTTPException(status_code=500, detail=f"Error guardando el backup: {exc}")
    finally:
        await file.close()

    size_mb = round(total_bytes / (1024 * 1024), 2)
    audit.log_event(
        request,
        "backups.local_upload",
        target=f"{clean_db}/{final_fn}",
        status="ok",
        detail=f"{size_mb} MB • SHA256:{sha256_hex[:12]}",
    )
    return JSONResponse({
        "ok": True,
        "db_name": clean_db,
        "filename": final_fn,
        "size_mb": size_mb,
        "sha256": sha256_hex,
        "message": f"Backup '{final_fn}' ({size_mb} MB) subido correctamente a '{clean_db}'.",
    })


@router.get("/api/backups/restore/status")
def get_backup_restore_status(request: Request):
    _require_auth(request)
    return JSONResponse({"ok": True, "restore_state": backup_manager.get_restore_state()})


@router.post("/api/backups/local/restore")
async def restore_local_backup_file(request: Request):
    _require_auth(request)
    data = await request.json()
    _verify_master_key(request, data.get("admin_password", ""), "backups.local_restore")

    source_db = str(data.get("source_db") or "").strip()
    filename = str(data.get("filename") or "").strip()
    target_db = str(data.get("target_db") or "").strip()
    pg_container = str(data.get("pg_container") or "").strip()
    overwrite = bool(data.get("overwrite"))
    restore_filestore = bool(data.get("restore_filestore", True))
    odoo_container = str(data.get("odoo_container") or "").strip()
    neutralize = bool(data.get("neutralize"))
    age_private_key = str(data.get("age_private_key") or "").strip()
    confirm_target_db = str(data.get("confirm_target_db") or "").strip()

    if not legacy_backups.DB_NAME_RE.match(target_db) or target_db in legacy_backups.PROTECTED_DATABASES:
        return JSONResponse({"ok": False, "message": "Nombre de base de datos destino inválido o protegido."}, status_code=400)

    try:
        src_path = backup_manager.resolve_local_backup_path(source_db, filename)
    except ValueError as ve:
        return JSONResponse({"ok": False, "message": str(ve)}, status_code=400)

    if not os.path.isfile(src_path):
        return JSONResponse({"ok": False, "message": "Archivo de backup local no encontrado."}, status_code=404)

    if not backup_manager.has_allowed_backup_extension(filename):
        return JSONResponse({"ok": False, "message": "Formato de archivo no soportado para restauración."}, status_code=400)

    if filename.lower().endswith(".age") and not age_private_key.startswith("AGE-SECRET-KEY-1"):
        return JSONResponse(
            {"ok": False, "message": "Este backup está cifrado con age. Ingrese la llave privada (AGE-SECRET-KEY-1...)."},
            status_code=400,
        )

    if overwrite and confirm_target_db != target_db:
        return JSONResponse(
            {"ok": False, "message": f"Para sobreescribir debe confirmar escribiendo exactamente '{target_db}'."},
            status_code=400,
        )

    # Pre-chequeo rápido de existencia en PostgreSQL si overwrite=False
    if not overwrite:
        try:
            inst = legacy_backups._resolve_pg_instance(target_db, pg_container)
            client = docker.from_env()
            pg_obj = legacy_backups._find_postgres_container(client, (inst or {}).get("container_name") or pg_container)
            if pg_obj:
                pg_user = (inst or {}).get("user") or discovery.PG_USER
                pg_pwd = (inst or {}).get("password") if inst is not None else discovery.PG_PASSWORD
                safe_lit = target_db.replace("'", "''")
                code_ex, out_ex = backup_manager._exec_pg_simple(
                    client, pg_obj.id, pg_user, pg_pwd, "postgres",
                    f"SELECT 1 FROM pg_database WHERE datname = '{safe_lit}';",
                )
                if code_ex == 0 and out_ex.strip() == "1":
                    return JSONResponse(
                        {
                            "ok": False,
                            "message": f"La base de datos '{target_db}' ya existe. Elija otro nombre o active la opción de sobreescribir.",
                        },
                        status_code=409,
                    )
        except Exception:
            pass

    source_label = f"{source_db}/{filename}"
    started, job_or_err = backup_manager.trigger_async_restore(
        src_path=src_path,
        source_label=source_label,
        target_db=target_db,
        pg_container=pg_container,
        overwrite=overwrite,
        restore_filestore=restore_filestore,
        odoo_container_name=odoo_container,
        neutralize=neutralize,
        age_private_key=age_private_key,
    )
    if not started:
        return JSONResponse({"ok": False, "message": job_or_err}, status_code=409)

    audit.log_event(
        request,
        "backups.local_restore",
        target=f"{source_label} -> {target_db}",
        status="ok",
        detail=f"Job={job_or_err} • Overwrite={overwrite} • Filestore={restore_filestore} • Neutralize={neutralize}",
    )
    return JSONResponse({
        "ok": True,
        "job_id": job_or_err,
        "message": f"Restauración de '{filename}' hacia '{target_db}' iniciada en segundo plano.",
    })


@router.get("/api/backups/rclone/files")
def list_rclone_backup_files_route(request: Request, remote: str = "", base_path: str = ""):
    _require_auth(request)
    try:
        res = backup_manager.list_rclone_backup_files(remote=remote, base_path=base_path)
        return JSONResponse({"ok": True, **res})
    except ValueError as ve:
        return JSONResponse({"ok": False, "message": str(ve), "files": []}, status_code=400)
    except Exception as exc:
        return JSONResponse({"ok": False, "message": str(exc), "files": []}, status_code=500)


@router.post("/api/backups/rclone/restore")
async def restore_rclone_backup_file(request: Request):
    _require_auth(request)
    data = await request.json()
    _verify_master_key(request, data.get("admin_password", ""), "backups.rclone_restore")

    remote = str(data.get("remote") or "").strip()
    base_path = str(data.get("base_path") or "").strip()
    rel_path = str(data.get("rel_path") or "").strip()
    target_db = str(data.get("target_db") or "").strip()
    pg_container = str(data.get("pg_container") or "").strip()
    overwrite = bool(data.get("overwrite"))
    restore_filestore = bool(data.get("restore_filestore", True))
    odoo_container = str(data.get("odoo_container") or "").strip()
    neutralize = bool(data.get("neutralize"))
    age_private_key = str(data.get("age_private_key") or "").strip()
    confirm_target_db = str(data.get("confirm_target_db") or "").strip()

    if not legacy_backups.DB_NAME_RE.match(target_db) or target_db in legacy_backups.PROTECTED_DATABASES:
        return JSONResponse({"ok": False, "message": "Nombre de base de datos destino inválido o protegido."}, status_code=400)

    try:
        rem_norm, clean_bp = backup_manager._validate_rclone_remote_and_path(remote, base_path)
        _, clean_rel = backup_manager._validate_rclone_remote_and_path(rem_norm, rel_path)
    except ValueError as ve:
        return JSONResponse({"ok": False, "message": str(ve)}, status_code=400)

    filename = os.path.basename(clean_rel)
    if not filename or not backup_manager.has_allowed_backup_extension(filename):
        return JSONResponse({"ok": False, "message": "Formato de archivo remoto no soportado para restauración."}, status_code=400)

    if filename.lower().endswith(".age") and not age_private_key.startswith("AGE-SECRET-KEY-1"):
        return JSONResponse(
            {"ok": False, "message": "Este backup está cifrado con age. Ingrese la llave privada (AGE-SECRET-KEY-1...)."},
            status_code=400,
        )

    if overwrite and confirm_target_db != target_db:
        return JSONResponse(
            {"ok": False, "message": f"Para sobreescribir debe confirmar escribiendo exactamente '{target_db}'."},
            status_code=400,
        )

    # Pre-chequeo rápido de existencia en PostgreSQL si overwrite=False
    if not overwrite:
        try:
            inst = legacy_backups._resolve_pg_instance(target_db, pg_container)
            client = docker.from_env()
            pg_obj = legacy_backups._find_postgres_container(client, (inst or {}).get("container_name") or pg_container)
            if pg_obj:
                pg_user = (inst or {}).get("user") or discovery.PG_USER
                pg_pwd = (inst or {}).get("password") if inst is not None else discovery.PG_PASSWORD
                safe_lit = target_db.replace("'", "''")
                code_ex, out_ex = backup_manager._exec_pg_simple(
                    client, pg_obj.id, pg_user, pg_pwd, "postgres",
                    f"SELECT 1 FROM pg_database WHERE datname = '{safe_lit}';",
                )
                if code_ex == 0 and out_ex.strip() == "1":
                    return JSONResponse(
                        {
                            "ok": False,
                            "message": f"La base de datos '{target_db}' ya existe. Elija otro nombre o active la opción de sobreescribir.",
                        },
                        status_code=409,
                    )
        except Exception:
            pass

    source_label = f"rclone:{rem_norm}{clean_bp}/{clean_rel}" if clean_bp else f"rclone:{rem_norm}{clean_rel}"
    started, job_or_err = backup_manager.trigger_async_restore(
        src_path="",
        source_label=source_label,
        target_db=target_db,
        pg_container=pg_container,
        overwrite=overwrite,
        restore_filestore=restore_filestore,
        odoo_container_name=odoo_container,
        neutralize=neutralize,
        age_private_key=age_private_key,
        rclone_remote=rem_norm,
        rclone_base_path=clean_bp,
        rclone_rel_path=clean_rel,
    )
    if not started:
        return JSONResponse({"ok": False, "message": job_or_err}, status_code=409)

    audit.log_event(
        request,
        "backups.rclone_restore",
        target=f"{source_label} -> {target_db}",
        status="ok",
        detail=f"Job={job_or_err} • Overwrite={overwrite} • Filestore={restore_filestore} • Neutralize={neutralize}",
    )
    return JSONResponse({
        "ok": True,
        "job_id": job_or_err,
        "message": f"Descarga y restauración de '{filename}' desde {rem_norm} hacia '{target_db}' iniciada en segundo plano.",
    })
