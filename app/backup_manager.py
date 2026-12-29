"""Motor de Respaldos Gestionados (Fase 3):
- Programación automática y ejecución en segundo plano.
- Verificación real de restauración (Restore-Test) en base temporal PostgreSQL.
- Cifrado asimétrico streaming con 'age' + manifiesto firmado SHA-256 / HMAC.
- Destinos combinables: Copia Local + rclone (Google Drive, etc.) + S3 / Cloudflare R2 / B2.
"""
from datetime import datetime, timezone
import glob
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import shutil
import socket as pysocket
import subprocess
import tarfile
import tempfile
import threading
import time
import zipfile
from typing import Any, Dict, List, Optional, Tuple

import boto3
from botocore.config import Config as BotoConfig
import docker

import backups as legacy_backups
import discovery
import notifications
import storage

_logger = logging.getLogger("sos_backup_mgr")
_run_lock = threading.Lock()
_restore_lock = threading.Lock()
_restore_state: Dict[str, Any] = {
    "running": False,
    "job_id": "",
    "source": "",
    "target_db": "",
    "pg_container": "",
    "step": "idle",
    "detail": "",
    "ok": None,
    "error": "",
    "started_at": 0,
    "finished_at": 0,
}

ALLOWED_BACKUP_EXTENSIONS = (
    ".zip.age",
    ".dump.age",
    ".sql.age",
    ".zip",
    ".dump",
    ".sql",
)
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9_.\-]")

POLICY_KEY = "backup_policy_config"
LOCAL_BACKUPS_ROOT = os.environ.get("PANEL_BACKUPS_DIR", "/app/backups" if os.path.isdir("/app") else os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backups")))
SIGNING_SECRET = os.environ.get("SOS_SSO_SECRET") or os.environ.get("PANEL_SESSION_SECRET") or "sos_manifest_key"

DEFAULT_POLICY: Dict[str, Any] = {
    "schedule_enabled": False,
    "schedule_hour": 2,
    "schedule_minute": 0,
    "target_databases": [],  # vacío = todas las BDs reales (no tmp_)
    "backup_format": "zip",  # 'zip' (con filestore) | 'dump' (solo SQL -Fc)
    "verify_restore": True,
    "encryption_enabled": False,
    "age_public_key": "",
    # Destino 1: Local
    "local_enabled": True,
    "local_retention_count": 2,
    # Destino 2: rclone
    "rclone_enabled": False,
    "rclone_remote": "",
    "rclone_base_path": "Backup/sos_cloud_panel",
    "rclone_retention_days": 14,
    # Destino 3: S3 / R2 / B2
    "s3_enabled": False,
    "s3_endpoint_url": "",
    "s3_region": "auto",
    "s3_bucket": "",
    "s3_prefix": "sos_cloud_panel",
    "s3_access_key": "",
    "s3_secret_key": "",
    "s3_retention_days": 14,
}


def get_backup_policy(mask_secrets: bool = False) -> Dict[str, Any]:
    os.makedirs(LOCAL_BACKUPS_ROOT, exist_ok=True)
    cfg = dict(DEFAULT_POLICY)
    raw = storage.get_setting(POLICY_KEY, "")
    if raw:
        try:
            saved = json.loads(raw)
            if isinstance(saved, dict):
                cfg.update(saved)
        except Exception:
            pass
    # Autocompletar primer remoto rclone disponible si no se ha definido uno aún
    if not cfg.get("rclone_remote"):
        remotes = list_rclone_remotes()
        if remotes:
            cfg["rclone_remote"] = remotes[0]
    if mask_secrets:
        sk = str(cfg.get("s3_secret_key") or "")
        if sk:
            cfg["s3_secret_key"] = ("••••••••" + sk[-4:]) if len(sk) > 6 else "••••••••"
    return cfg


def save_backup_policy(incoming: Dict[str, Any]) -> Dict[str, Any]:
    current = get_backup_policy(mask_secrets=False)
    for k in DEFAULT_POLICY:
        if k not in incoming:
            continue
        val = incoming[k]
        if k == "s3_secret_key" and isinstance(val, str) and val.startswith("••••"):
            continue
        if isinstance(DEFAULT_POLICY[k], bool):
            current[k] = bool(val)
        elif isinstance(DEFAULT_POLICY[k], int):
            try:
                current[k] = int(val)
            except (ValueError, TypeError):
                pass
        elif isinstance(DEFAULT_POLICY[k], list):
            if isinstance(val, list):
                current[k] = [str(x).strip() for x in val if str(x).strip()]
        else:
            current[k] = str(val or "").strip()

    current["schedule_hour"] = max(0, min(23, int(current["schedule_hour"])))
    current["schedule_minute"] = max(0, min(59, int(current["schedule_minute"])))
    current["local_retention_count"] = max(0, min(60, int(current["local_retention_count"])))
    current["rclone_retention_days"] = max(0, min(3650, int(current["rclone_retention_days"])))
    current["s3_retention_days"] = max(0, min(3650, int(current["s3_retention_days"])))
    if current["backup_format"] not in ("zip", "dump"):
        current["backup_format"] = "zip"

    if current["encryption_enabled"] and not current["age_public_key"].startswith("age1"):
        raise ValueError("Para activar el cifrado debe ingresar o generar una llave pública 'age1...' válida.")

    storage.set_setting(POLICY_KEY, json.dumps(current))
    return get_backup_policy(mask_secrets=True)


def get_client_backup_policy(client_id: int, mask_secrets: bool = False) -> Dict[str, Any]:
    """Retorna la política de respaldo de un cliente (use_custom + campos de política)."""
    global_pol = get_backup_policy(mask_secrets=False)
    row = storage.get_client_backup_policy_raw(client_id)
    cfg = dict(DEFAULT_POLICY)
    use_custom = False
    if row:
        use_custom = bool(row.get("use_custom"))
        try:
            saved = json.loads(row.get("policy_json") or "{}")
            if isinstance(saved, dict):
                cfg.update(saved)
        except Exception:
            pass
    else:
        # Pre-rellenar valores por defecto útiles desde la política global (sin copiar secretos)
        cfg["backup_format"] = global_pol.get("backup_format", "zip")
        cfg["verify_restore"] = bool(global_pol.get("verify_restore", True))
        cfg["local_enabled"] = bool(global_pol.get("local_enabled", True))
        cfg["local_retention_count"] = int(global_pol.get("local_retention_count", 2))
        cfg["rclone_remote"] = global_pol.get("rclone_remote", "")

    if not cfg.get("rclone_remote"):
        remotes = list_rclone_remotes()
        if remotes:
            cfg["rclone_remote"] = remotes[0]

    if mask_secrets:
        sk = str(cfg.get("s3_secret_key") or "")
        if sk:
            cfg["s3_secret_key"] = ("••••••••" + sk[-4:]) if len(sk) > 6 else "••••••••"

    cfg["use_custom"] = use_custom
    cfg["client_id"] = int(client_id)
    return cfg


def save_client_backup_policy(client_id: int, use_custom: bool, incoming: Dict[str, Any]) -> Dict[str, Any]:
    current = get_client_backup_policy(client_id, mask_secrets=False)
    for k in DEFAULT_POLICY:
        if k not in incoming:
            continue
        val = incoming[k]
        if k == "s3_secret_key" and isinstance(val, str) and val.startswith("••••"):
            continue
        if isinstance(DEFAULT_POLICY[k], bool):
            current[k] = bool(val)
        elif isinstance(DEFAULT_POLICY[k], int):
            try:
                current[k] = int(val)
            except (ValueError, TypeError):
                pass
        elif isinstance(DEFAULT_POLICY[k], list):
            if isinstance(val, list):
                current[k] = [str(x).strip() for x in val if str(x).strip()]
        else:
            current[k] = str(val or "").strip()

    current["schedule_hour"] = max(0, min(23, int(current["schedule_hour"])))
    current["schedule_minute"] = max(0, min(59, int(current["schedule_minute"])))
    current["local_retention_count"] = max(0, min(60, int(current["local_retention_count"])))
    current["rclone_retention_days"] = max(0, min(3650, int(current["rclone_retention_days"])))
    current["s3_retention_days"] = max(0, min(3650, int(current["s3_retention_days"])))
    if current["backup_format"] not in ("zip", "dump"):
        current["backup_format"] = "zip"

    if use_custom and current["encryption_enabled"] and not current["age_public_key"].startswith("age1"):
        raise ValueError("Para activar el cifrado en este cliente debe ingresar una llave pública 'age1...' válida.")

    to_store = {k: current[k] for k in DEFAULT_POLICY}
    storage.save_client_backup_policy_raw(client_id, bool(use_custom), json.dumps(to_store))
    return get_client_backup_policy(client_id, mask_secrets=True)


def resolve_effective_policy_for_db(db_name: str, fallback_policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Si la BD pertenece a un cliente con política personalizada activa, la retorna; si no, la global."""
    owners = storage.find_clients_by_db_name(db_name)
    for cl in owners:
        cpol = get_client_backup_policy(int(cl["id"]), mask_secrets=False)
        if cpol.get("use_custom"):
            return cpol
    return fallback_policy if fallback_policy is not None else get_backup_policy(mask_secrets=False)


# --- rclone & age helpers ---

def _resolve_rclone_cmd_base() -> List[str]:
    primary_conf = "/root/.config/rclone/rclone.conf"
    if os.path.isfile(primary_conf) and os.path.getsize(primary_conf) > 0:
        return ["rclone", "--config", primary_conf]

    fallback_conf = os.path.join(os.path.dirname(storage.DB_PATH), "rclone.conf")
    if not os.path.isfile(fallback_conf):
        for candidate in glob.glob("/hostfs/home/*/.config/rclone/rclone.conf"):
            if os.path.isfile(candidate) and os.path.getsize(candidate) > 0:
                shutil.copy2(candidate, fallback_conf)
                break
    if os.path.isfile(fallback_conf):
        return ["rclone", "--config", fallback_conf]
    return ["rclone"]


def list_rclone_remotes() -> List[str]:
    if not shutil.which("rclone"):
        return []
    try:
        res = subprocess.run(
            _resolve_rclone_cmd_base() + ["listremotes"],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        if res.returncode == 0:
            return [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    except Exception:
        pass
    return []


def generate_age_keypair() -> Dict[str, str]:
    if not shutil.which("age-keygen"):
        raise RuntimeError("El binario 'age-keygen' no está disponible en el contenedor.")
    res = subprocess.run(["age-keygen"], capture_output=True, text=True, timeout=5, check=True)
    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    pub_m = re.search(r"(age1[a-z0-9]{50,})", combined)
    sec_m = re.search(r"(AGE-SECRET-KEY-1[A-Z0-9]{50,})", combined)
    if not pub_m or not sec_m:
        raise RuntimeError("No se pudo extraer el par de llaves age.")
    return {"public_key": pub_m.group(1), "private_key": sec_m.group(1)}


def _encrypt_file_with_age(src_path: str, public_key: str) -> str:
    dest_path = src_path + ".age"
    res = subprocess.run(
        ["age", "-r", public_key.strip(), "-o", dest_path, src_path],
        capture_output=True,
        text=True,
        timeout=1800,
        check=False,
    )
    if res.returncode != 0 or not os.path.isfile(dest_path) or os.path.getsize(dest_path) == 0:
        raise RuntimeError(f"Fallo cifrado age: {(res.stderr or '').strip()}")
    return dest_path


def _sha256_file(filepath: str) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(524288)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# --- Verificación real de restauración en PostgreSQL (Restore-Test) ---

def _exec_pg_simple(client: docker.DockerClient, container_id: str, user: str, password: str, dbname: str, sql_cmd: str) -> Tuple[int, str]:
    cmd = ["psql", "-U", user, "-d", dbname, "-t", "-A", "-c", sql_cmd]
    exec_id = client.api.exec_create(
        container_id,
        cmd,
        environment={"PGPASSWORD": password} if password else {},
        stdout=True,
        stderr=True,
    )["Id"]
    out_chunks = []
    for out_c, err_c in client.api.exec_start(exec_id, stream=True, demux=True):
        if out_c:
            out_chunks.append(out_c.decode("utf-8", errors="replace"))
        if err_c:
            out_chunks.append(err_c.decode("utf-8", errors="replace"))
    code = client.api.exec_inspect(exec_id).get("ExitCode") or 0
    return code, "".join(out_chunks).strip()


def _stream_file_to_pg_exec(
    client: docker.DockerClient,
    container_id: str,
    cmd: List[str],
    password: str,
    filepath: str,
) -> int:
    exec_id = client.api.exec_create(
        container_id,
        cmd,
        stdin=True,
        stdout=True,
        stderr=True,
        environment={"PGPASSWORD": password} if password else {},
    )["Id"]
    sock = client.api.exec_start(exec_id, detach=False, tty=False, stream=False, socket=True)
    raw_sock = getattr(sock, "_sock", sock)
    try:
        with open(filepath, "rb") as f:
            while True:
                buf = f.read(262144)
                if not buf:
                    break
                raw_sock.sendall(buf)
        try:
            raw_sock.shutdown(pysocket.SHUT_WR)
        except OSError:
            pass
        while True:
            data = raw_sock.recv(65536)
            if not data:
                break
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return int(client.api.exec_inspect(exec_id).get("ExitCode") or 0)


def _verify_restore_in_temp_db(
    client: docker.DockerClient,
    pg_container_obj,
    pg_user: str,
    pg_password: str,
    db_name: str,
    dump_path: str,
    is_custom_format: bool,
) -> Tuple[bool, str]:
    slug = re.sub(r"[^a-z0-9]", "", db_name.lower())[:18] or "db"
    temp_db = f"_sos_verify_{slug}_{secrets.token_hex(3)}"
    t0 = time.perf_counter()

    code_c, out_c = _exec_pg_simple(
        client, pg_container_obj.id, pg_user, pg_password, "postgres", f'CREATE DATABASE "{temp_db}";'
    )
    if code_c != 0:
        return False, f"No se pudo crear BD temporal: {out_c[:160]}"

    try:
        if is_custom_format:
            cmd = ["pg_restore", "-U", pg_user, "-d", temp_db, "--no-owner", "--no-privileges"]
        else:
            cmd = ["psql", "-U", pg_user, "-d", temp_db, "-q"]

        _stream_file_to_pg_exec(client, pg_container_obj.id, cmd, pg_password, dump_path)

        check_sql = (
            "SELECT json_build_object("
            "'mods', (SELECT COUNT(*) FROM ir_module_module WHERE state='installed'),"
            "'users', (SELECT COUNT(*) FROM res_users WHERE active=true),"
            "'companies', (SELECT COUNT(*) FROM res_company)"
            ");"
        )
        v_code, v_out = _exec_pg_simple(client, pg_container_obj.id, pg_user, pg_password, temp_db, check_sql)
        elapsed = round(time.perf_counter() - t0, 1)
        if v_code != 0 or not v_out:
            return False, f"Fallo validación de tablas Odoo tras restaurar ({elapsed}s): {v_out[:140]}"

        # Tomar última línea JSON válida
        stats = json.loads(v_out.splitlines()[-1])
        mods = int(stats.get("mods") or 0)
        users = int(stats.get("users") or 0)
        comps = int(stats.get("companies") or 0)
        if mods <= 0 or comps <= 0:
            return False, f"BD restaurada incompleta (mods={mods}, companies={comps})"

        return True, f"Restore-Test OK en {elapsed}s ({mods} módulos, {users} usuarios, {comps} empresa{'s' if comps != 1 else ''})"
    except Exception as exc:
        return False, f"Excepción en Restore-Test: {str(exc)[:180]}"
    finally:
        _exec_pg_simple(
            client,
            pg_container_obj.id,
            pg_user,
            pg_password,
            "postgres",
            f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{temp_db}' AND pid <> pg_backend_pid();",
        )
        _exec_pg_simple(
            client,
            pg_container_obj.id,
            pg_user,
            pg_password,
            "postgres",
            f'DROP DATABASE IF EXISTS "{temp_db}";',
        )


# --- Destinos de almacenamiento ---

def _store_local(db_name: str, final_file: str, manifest_file: str, retention_count: int) -> Dict[str, Any]:
    if retention_count <= 0:
        return {"ok": True, "skipped": True, "detail": "Retención local en 0 (solo nube)"}

    dest_dir = os.path.join(LOCAL_BACKUPS_ROOT, db_name)
    os.makedirs(dest_dir, exist_ok=True)
    dest_file = os.path.join(dest_dir, os.path.basename(final_file))
    dest_manifest = os.path.join(dest_dir, os.path.basename(manifest_file))
    shutil.copy2(final_file, dest_file)
    shutil.copy2(manifest_file, dest_manifest)

    # Aplicar rotación local por cantidad
    backups_in_dir = sorted(
        [
            os.path.join(dest_dir, f)
            for f in os.listdir(dest_dir)
            if not f.endswith(".manifest.json") and os.path.isfile(os.path.join(dest_dir, f))
        ],
        key=lambda p: os.path.getmtime(p),
        reverse=True,
    )
    for old_path in backups_in_dir[retention_count:]:
        try:
            os.remove(old_path)
            mf = old_path + ".manifest.json"
            if os.path.isfile(mf):
                os.remove(mf)
        except OSError:
            pass

    return {"ok": True, "path": f"{db_name}/{os.path.basename(final_file)}"}


def _upload_rclone(policy: Dict[str, Any], db_name: str, final_file: str, manifest_file: str) -> Dict[str, Any]:
    remote = (policy.get("rclone_remote") or "").strip()
    if not remote:
        raise RuntimeError("No se configuró el nombre del remoto rclone.")
    if not remote.endswith(":"):
        remote += ":"
    base_path = (policy.get("rclone_base_path") or "Backup/sos_cloud_panel").strip("/")
    server_slug = re.sub(r"[^A-Za-z0-9_.\-]", "_", discovery.DEFAULT_BASE_DOMAIN)
    remote_target = f"{remote}{base_path}/{server_slug}/{db_name}"

    cmd_base = _resolve_rclone_cmd_base()
    # Flags anti-429 para Google Drive / remotos con límite de tasa:
    # menos llamadas por archivo (chunk 32M), pacing suave y reintentos con espera.
    copy_flags = [
        "--transfers", "1",
        "--tpslimit", "2",
        "--tpslimit-burst", "2",
        "--drive-chunk-size", "32M",
        "--drive-pacer-min-sleep", "200ms",
        "--retries", "6",
        "--low-level-retries", "10",
        "--retries-sleep", "15s",
    ]
    for fpath in (final_file, manifest_file):
        last_err = ""
        for attempt in range(1, 4):
            res = subprocess.run(
                cmd_base + ["copy", fpath, remote_target] + copy_flags,
                capture_output=True,
                text=True,
                timeout=3600,
                check=False,
            )
            if res.returncode == 0:
                last_err = ""
                break
            last_err = (res.stderr or res.stdout or "").strip()
            is_rate_limit = any(k in last_err.lower() for k in ("429", "ratelimit", "too many requests", "sorry..."))
            if is_rate_limit and attempt < 3:
                wait_s = 30 * attempt
                _logger.warning(
                    "rclone 429/rate-limit subiendo %s (intento %d/3); reintentando en %ds...",
                    os.path.basename(fpath), attempt, wait_s,
                )
                time.sleep(wait_s)
                continue
            break
        if last_err:
            raise RuntimeError(f"rclone error: {last_err[:220]}")

    ret_days = int(policy.get("rclone_retention_days") or 0)
    if ret_days > 0:
        subprocess.run(
            cmd_base + ["delete", remote_target, "--min-age", f"{ret_days}d", "--tpslimit", "2"],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    return {"ok": True, "remote_path": f"{remote_target}/{os.path.basename(final_file)}"}


def _build_s3_client(policy: Dict[str, Any]):
    endpoint = (policy.get("s3_endpoint_url") or "").strip() or None
    region = (policy.get("s3_region") or "us-east-1").strip() or "us-east-1"
    ak = (policy.get("s3_access_key") or "").strip()
    sk = (policy.get("s3_secret_key") or "").strip()
    if not ak or not sk or not policy.get("s3_bucket"):
        raise RuntimeError("Configuración S3/R2 incompleta (bucket, access_key o secret_key).")
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        region_name=region,
        aws_access_key_id=ak,
        aws_secret_access_key=sk,
        config=BotoConfig(signature_version="s3v4", connect_timeout=10, read_timeout=120),
    )


def _upload_s3(policy: Dict[str, Any], db_name: str, final_file: str, manifest_file: str) -> Dict[str, Any]:
    s3 = _build_s3_client(policy)
    bucket = policy["s3_bucket"].strip()
    prefix = (policy.get("s3_prefix") or "sos_cloud_panel").strip("/")
    server_slug = re.sub(r"[^A-Za-z0-9_.\-]", "_", discovery.DEFAULT_BASE_DOMAIN)
    dir_prefix = f"{prefix}/{server_slug}/{db_name}"

    key_main = f"{dir_prefix}/{os.path.basename(final_file)}"
    key_manifest = f"{dir_prefix}/{os.path.basename(manifest_file)}"
    s3.upload_file(final_file, bucket, key_main)
    s3.upload_file(manifest_file, bucket, key_manifest)

    ret_days = int(policy.get("s3_retention_days") or 0)
    if ret_days > 0:
        cutoff_ts = time.time() - (ret_days * 86400)
        try:
            resp = s3.list_objects_v2(Bucket=bucket, Prefix=dir_prefix + "/")
            for obj in resp.get("Contents") or []:
                lm = obj.get("LastModified")
                if lm and lm.timestamp() < cutoff_ts:
                    s3.delete_object(Bucket=bucket, Key=obj["Key"])
        except Exception as exc:
            _logger.warning("Aviso aplicando retención S3 en %s: %s", dir_prefix, exc)

    return {"ok": True, "s3_uri": f"s3://{bucket}/{key_main}"}


def test_destination_connection(dest_type: str) -> Tuple[bool, str]:
    policy = get_backup_policy(mask_secrets=False)
    if dest_type == "rclone":
        remote = (policy.get("rclone_remote") or "").strip()
        if not remote:
            return False, "Configure primero el nombre del remoto rclone."
        if not remote.endswith(":"):
            remote += ":"
        res = subprocess.run(
            _resolve_rclone_cmd_base() + ["lsd", remote],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if res.returncode == 0:
            return True, f"Conexión exitosa con '{remote}'."
        return False, f"Error en '{remote}': {(res.stderr or res.stdout or '').strip()[:220]}"

    if dest_type == "s3":
        try:
            s3 = _build_s3_client(policy)
            bucket = policy["s3_bucket"].strip()
            s3.list_objects_v2(Bucket=bucket, MaxKeys=1)
            return True, f"Conexión exitosa al bucket S3/R2 '{bucket}'."
        except Exception as exc:
            return False, f"Error conectando a S3/R2: {str(exc)[:220]}"

    return False, "Tipo de destino desconocido."


# --- Ejecución principal de un Backup Verificado ---

def execute_single_backup(
    db_name: str,
    pg_container: str = "",
    trigger_type: str = "manual",
    override_policy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    policy = override_policy or get_backup_policy(mask_secrets=False)
    fmt = policy.get("backup_format", "zip")
    inst = legacy_backups._resolve_pg_instance(db_name, pg_container)
    target_cname = (inst or {}).get("container_name") or pg_container

    run_id = storage.create_backup_run(db_name=db_name, pg_container=target_cname, fmt=fmt, trigger_type=trigger_type)
    tmp_dir = tempfile.mkdtemp(prefix="sos_managed_bkp_")

    try:
        if not any([policy.get("local_enabled"), policy.get("rclone_enabled"), policy.get("s3_enabled")]):
            raise RuntimeError("Debe habilitar al menos un destino de almacenamiento (Local, rclone o S3/R2).")

        client = docker.from_env()
        pg_container_obj = legacy_backups._find_postgres_container(client, target_cname)
        if not pg_container_obj:
            raise RuntimeError("No se encontró contenedor PostgreSQL activo para ejecutar el respaldo.")

        pg_user = (inst or {}).get("user") or discovery.PG_USER
        pg_password = (inst or {}).get("password") if inst is not None else discovery.PG_PASSWORD
        ts_str = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M-%S")

        restore_tested = False
        restore_ok = False
        restore_detail = "Omitido por configuración"

        if fmt == "dump":
            base_filename = f"{db_name}_{ts_str}.dump"
            archive_path = os.path.join(tmp_dir, base_filename)
            legacy_backups._run_pg_dump_to_file(client, pg_container_obj, db_name, "-Fc", archive_path, pg_user, pg_password)
            if policy.get("verify_restore", True):
                restore_tested = True
                restore_ok, restore_detail = _verify_restore_in_temp_db(
                    client, pg_container_obj, pg_user, pg_password, db_name, archive_path, is_custom_format=True
                )
        else:
            dump_sql_path = os.path.join(tmp_dir, "dump.sql")
            legacy_backups._run_pg_dump_to_file(client, pg_container_obj, db_name, "-Fp", dump_sql_path, pg_user, pg_password)
            if policy.get("verify_restore", True):
                restore_tested = True
                restore_ok, restore_detail = _verify_restore_in_temp_db(
                    client, pg_container_obj, pg_user, pg_password, db_name, dump_sql_path, is_custom_format=False
                )

            manifest_odoo = legacy_backups._build_odoo_manifest(db_name, inst)
            filestore_dir = legacy_backups._find_filestore_dir(client, db_name, inst)
            base_filename = f"{db_name}_{ts_str}.zip"
            archive_path = os.path.join(tmp_dir, base_filename)
            with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
                zf.write(dump_sql_path, "dump.sql")
                zf.writestr("manifest.json", json.dumps(manifest_odoo, indent=4, ensure_ascii=False))
                legacy_backups._write_filestore_to_zip(zf, filestore_dir)
            try:
                os.remove(dump_sql_path)
            except OSError:
                pass

        if restore_tested and not restore_ok:
            raise RuntimeError(f"Verificación de restauración fallida: {restore_detail}")

        encrypted = False
        final_path = archive_path
        if policy.get("encryption_enabled") and policy.get("age_public_key"):
            final_path = _encrypt_file_with_age(archive_path, policy["age_public_key"])
            encrypted = True

        final_filename = os.path.basename(final_path)
        size_bytes = os.path.getsize(final_path)
        sha256_hex = _sha256_file(final_path)

        # Construir manifiesto criptográfico firmado
        manifest_payload = {
            "sos_backup_manifest": "1.0",
            "db_name": db_name,
            "pg_container": pg_container_obj.name,
            "filename": final_filename,
            "format": fmt,
            "encrypted_age": encrypted,
            "size_bytes": size_bytes,
            "sha256": sha256_hex,
            "restore_tested": restore_tested,
            "restore_ok": restore_ok,
            "restore_detail": restore_detail,
            "created_at_utc": ts_str,
        }
        canonical = json.dumps(manifest_payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        manifest_payload["signature_hmac_sha256"] = hmac.new(
            SIGNING_SECRET.encode("utf-8"), canonical, hashlib.sha256
        ).hexdigest()

        manifest_path = final_path + ".manifest.json"
        with open(manifest_path, "w", encoding="utf-8") as mf:
            json.dump(manifest_payload, mf, indent=2, ensure_ascii=False)

        # Enviar a destinos habilitados
        destinations_res: Dict[str, Any] = {}
        dest_errors = []

        if policy.get("rclone_enabled"):
            try:
                destinations_res["rclone"] = _upload_rclone(policy, db_name, final_path, manifest_path)
            except Exception as e:
                destinations_res["rclone"] = {"ok": False, "error": str(e)}
                dest_errors.append(f"rclone: {e}")

        if policy.get("s3_enabled"):
            try:
                destinations_res["s3"] = _upload_s3(policy, db_name, final_path, manifest_path)
            except Exception as e:
                destinations_res["s3"] = {"ok": False, "error": str(e)}
                dest_errors.append(f"S3: {e}")

        if policy.get("local_enabled"):
            try:
                destinations_res["local"] = _store_local(
                    db_name, final_path, manifest_path, int(policy.get("local_retention_count") or 0)
                )
            except Exception as e:
                destinations_res["local"] = {"ok": False, "error": str(e)}
                dest_errors.append(f"local: {e}")

        any_ok = any(v.get("ok") and not v.get("skipped") for v in destinations_res.values())
        if dest_errors and not any_ok:
            raise RuntimeError("Fallaron todos los destinos: " + " | ".join(dest_errors))

        final_status = "partial" if dest_errors else "ok"
        err_msg = " | ".join(dest_errors)

        storage.finish_backup_run(
            run_id=run_id,
            status=final_status,
            filename=final_filename,
            size_bytes=size_bytes,
            sha256=sha256_hex,
            encrypted=encrypted,
            restore_tested=restore_tested,
            restore_ok=restore_ok,
            restore_detail=restore_detail,
            destinations_json=json.dumps(destinations_res, ensure_ascii=False),
            error=err_msg,
        )

        inc_key = f"backup:{db_name}"
        if final_status == "ok":
            notifications.resolve_incident_if_open(
                inc_key,
                f"Respaldo verificado restablecido: {db_name}",
                f"{final_filename} ({round(size_bytes / (1024*1024), 2)} MB) • {restore_detail}",
            )
            notifications.notify_clients_for_db(
                db_name=db_name,
                event_type="backup_ok",
                severity="info",
                title=f"Respaldo verificado completado: {db_name}",
                detail=f"{final_filename} ({round(size_bytes / (1024*1024), 2)} MB) • {restore_detail}",
            )
        else:
            notifications.report_incident(
                inc_key,
                "backup_partial",
                "warning",
                db_name,
                f"Respaldo parcial en {db_name}",
                err_msg,
            )

        return {"ok": True, "run_id": run_id, "status": final_status, "filename": final_filename, "restore_detail": restore_detail}

    except Exception as exc:
        err_str = str(exc)
        _logger.error("Fallo en respaldo gestionado de '%s': %s", db_name, err_str)
        storage.finish_backup_run(
            run_id=run_id,
            status="failed",
            error=err_str,
        )
        notifications.report_incident(
            incident_key=f"backup:{db_name}",
            kind="backup_failed",
            severity="critical",
            target=db_name,
            title=f"Fallo en respaldo automático de {db_name}",
            detail=err_str[:300],
        )
        return {"ok": False, "run_id": run_id, "status": "failed", "error": err_str}
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def run_batch_backups(targets: Optional[List[Tuple[str, str]]] = None, trigger_type: str = "scheduled") -> List[Dict[str, Any]]:
    if not _run_lock.acquire(blocking=False):
        _logger.info("Ya hay un lote de respaldos en ejecución; omitiendo disparo duplicado.")
        return []
    try:
        policy = get_backup_policy(mask_secrets=False)
        # Si es ejecución programada global, omitir BDs que tienen programación propia por cliente
        custom_sched_dbs = set()
        if trigger_type == "scheduled" and targets is None:
            for cp in storage.list_custom_client_backup_policies():
                try:
                    cpol = json.loads(cp.get("policy_json") or "{}")
                except Exception:
                    cpol = {}
                if cpol.get("schedule_enabled"):
                    for row in storage.get_client_databases(int(cp["client_id"])):
                        custom_sched_dbs.add(str(row["db_name"]))

        if targets is None:
            all_dbs = discovery.discover_odoo_databases({})
            selected_names = set(policy.get("target_databases") or [])
            targets = []
            for d in all_dbs:
                name = str(d.get("name") or "")
                if not name or name.startswith("Error") or name.lower().startswith("tmp_") or name.startswith("_sos_verify_"):
                    continue
                if selected_names and name not in selected_names:
                    continue
                if name in custom_sched_dbs:
                    continue
                targets.append((name, d.get("pg_container") or ""))

        results = []
        for db_name, pg_cont in targets:
            eff_pol = resolve_effective_policy_for_db(db_name, fallback_policy=policy)
            results.append(execute_single_backup(db_name, pg_cont, trigger_type=trigger_type, override_policy=eff_pol))
        return results
    finally:
        _run_lock.release()


def run_client_scheduled_backups(client_id: int) -> List[Dict[str, Any]]:
    if not _run_lock.acquire(blocking=False):
        _logger.info("Ya hay un lote de respaldos en ejecución; omitiendo job de cliente %s.", client_id)
        return []
    try:
        cl = storage.get_client(client_id)
        if not cl or not cl.get("active"):
            return []
        cpol = get_client_backup_policy(client_id, mask_secrets=False)
        if not cpol.get("use_custom"):
            cpol = get_backup_policy(mask_secrets=False)
        results = []
        for row in cl.get("databases", []):
            db_name = str(row.get("db_name") or "").strip()
            pg_cont = str(row.get("pg_container") or "").strip()
            if db_name:
                results.append(execute_single_backup(db_name, pg_cont, trigger_type=f"client:{client_id}", override_policy=cpol))
        return results
    finally:
        _run_lock.release()


def trigger_async_backup(targets: Optional[List[Tuple[str, str]]] = None, trigger_type: str = "manual") -> bool:
    if _run_lock.locked():
        return False
    threading.Thread(
        target=run_batch_backups,
        kwargs={"targets": targets, "trigger_type": trigger_type},
        name="sos-backup-worker",
        daemon=True,
    ).start()
    return True


def list_local_backup_files() -> List[Dict[str, Any]]:
    os.makedirs(LOCAL_BACKUPS_ROOT, exist_ok=True)
    items: List[Dict[str, Any]] = []
    for db_dir in sorted(os.listdir(LOCAL_BACKUPS_ROOT)):
        full_dir = os.path.join(LOCAL_BACKUPS_ROOT, db_dir)
        if not os.path.isdir(full_dir):
            continue
        for fname in os.listdir(full_dir):
            if fname.endswith(".manifest.json") or fname.endswith(".part"):
                continue
            fpath = os.path.join(full_dir, fname)
            if not os.path.isfile(fpath):
                continue
            st = os.stat(fpath)
            lower_fn = fname.lower()
            if lower_fn.endswith(".zip") or lower_fn.endswith(".zip.age"):
                fmt_kind = "zip"
            elif lower_fn.endswith(".dump") or lower_fn.endswith(".dump.age"):
                fmt_kind = "dump"
            elif lower_fn.endswith(".sql") or lower_fn.endswith(".sql.age"):
                fmt_kind = "sql"
            else:
                fmt_kind = "other"
            items.append({
                "db_name": db_dir,
                "filename": fname,
                "rel_path": f"{db_dir}/{fname}",
                "size_mb": round(st.st_size / (1024 * 1024), 2),
                "mtime": int(st.st_mtime),
                "encrypted": lower_fn.endswith(".age"),
                "format": fmt_kind,
            })
    items.sort(key=lambda x: x["mtime"], reverse=True)
    return items


# --- Subida manual y Restauración desde copias locales ---

def get_restore_state() -> Dict[str, Any]:
    return dict(_restore_state)


def _set_restore_state(**kwargs: Any) -> None:
    _restore_state.update(kwargs)


def sanitize_backup_filename(raw_name: str) -> str:
    base = os.path.basename(str(raw_name or "").strip().replace("\\", "/"))
    cleaned = SAFE_FILENAME_RE.sub("_", base).strip(".")
    return cleaned[:180]


def has_allowed_backup_extension(filename: str) -> bool:
    low = (filename or "").lower()
    return any(low.endswith(ext) for ext in ALLOWED_BACKUP_EXTENSIONS)


def split_backup_extension(filename: str) -> Tuple[str, str]:
    low = filename.lower()
    for ext in ALLOWED_BACKUP_EXTENSIONS:
        if low.endswith(ext):
            return filename[: -len(ext)], filename[-len(ext) :]
    stem, ext = os.path.splitext(filename)
    return stem, ext


def resolve_local_backup_path(db_name: str, filename: str) -> str:
    safe_db = os.path.basename(str(db_name or "").strip())
    safe_fn = os.path.basename(str(filename or "").strip())
    if not safe_db or not safe_fn or safe_db != db_name or safe_fn != filename or ".." in safe_fn or ".." in safe_db:
        raise ValueError("Ruta de backup inválida.")
    root_real = os.path.realpath(LOCAL_BACKUPS_ROOT)
    candidate = os.path.realpath(os.path.join(root_real, safe_db, safe_fn))
    if not candidate.startswith(root_real + os.sep):
        raise ValueError("Ruta fuera del directorio de backups.")
    return candidate


def write_uploaded_backup_manifest(db_name: str, final_path: str, sha256_hex: str) -> str:
    fname = os.path.basename(final_path)
    low = fname.lower()
    if low.endswith(".zip") or low.endswith(".zip.age"):
        fmt = "zip"
    elif low.endswith(".dump") or low.endswith(".dump.age"):
        fmt = "dump"
    else:
        fmt = "sql"
    ts_str = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M-%S")
    payload = {
        "sos_backup_manifest": "1.0",
        "source": "manual_upload",
        "db_name": db_name,
        "filename": fname,
        "format": fmt,
        "encrypted_age": low.endswith(".age"),
        "size_bytes": os.path.getsize(final_path),
        "sha256": sha256_hex,
        "restore_tested": False,
        "restore_ok": False,
        "restore_detail": "Subido manualmente desde PC",
        "created_at_utc": ts_str,
    }
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    payload["signature_hmac_sha256"] = hmac.new(
        SIGNING_SECRET.encode("utf-8"), canonical, hashlib.sha256
    ).hexdigest()
    manifest_path = final_path + ".manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as mf:
        json.dump(payload, mf, indent=2, ensure_ascii=False)
    return manifest_path


def _decrypt_file_with_age(src_path: str, private_key: str, dest_dir: str) -> str:
    if not shutil.which("age"):
        raise RuntimeError("El binario 'age' no está disponible en el contenedor para descifrar el backup.")
    key_clean = (private_key or "").strip()
    if not key_clean.startswith("AGE-SECRET-KEY-1"):
        raise RuntimeError("La llave privada age debe iniciar con 'AGE-SECRET-KEY-1...'.")
    base_name = os.path.basename(src_path)
    if base_name.lower().endswith(".age"):
        base_name = base_name[:-4]
    dest_path = os.path.join(dest_dir, base_name)
    key_file = os.path.join(dest_dir, f".age_key_{secrets.token_hex(6)}")
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as kf:
            kf.write(key_clean + "\n")
        res = subprocess.run(
            ["age", "-d", "-i", key_file, "-o", dest_path, src_path],
            capture_output=True,
            text=True,
            timeout=1800,
            check=False,
        )
        if res.returncode != 0 or not os.path.isfile(dest_path) or os.path.getsize(dest_path) == 0:
            raise RuntimeError(f"Error descifrando con age: {(res.stderr or res.stdout or 'clave incorrecta').strip()[:200]}")
        return dest_path
    finally:
        try:
            os.remove(key_file)
        except OSError:
            pass


def _safe_extract_odoo_zip(zip_path: str, extract_dir: str, extract_filestore: bool) -> Tuple[str, Optional[str]]:
    """Extrae de forma segura dump.sql (o .dump) y opcionalmente filestore/ evitando Zip Slip."""
    if not zipfile.is_zipfile(zip_path):
        raise RuntimeError("El archivo ZIP no es válido o está corrupto.")

    dump_file: Optional[str] = None
    filestore_root = os.path.join(extract_dir, "filestore")
    has_filestore = False
    extract_real = os.path.realpath(extract_dir)

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            name = (info.filename or "").replace("\\", "/")
            if not name or name.startswith("/") or ".." in name.split("/"):
                continue
            # Omitir symlinks dentro del ZIP
            if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                continue

            norm = name.lstrip("./")
            is_dump_candidate = norm.lower() in ("dump.sql", "dump.dump") or (
                "/" not in norm and (norm.lower().endswith(".sql") or norm.lower().endswith(".dump"))
            )
            is_filestore_entry = norm.startswith("filestore/") and not info.is_dir()

            if is_dump_candidate and dump_file is None:
                target = os.path.realpath(os.path.join(extract_real, os.path.basename(norm)))
                if not target.startswith(extract_real + os.sep):
                    continue
                with zf.open(info, "r") as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)
                dump_file = target
            elif extract_filestore and is_filestore_entry:
                rel = norm[len("filestore/") :]
                if not rel or rel.startswith("/") or ".." in rel.split("/"):
                    continue
                target = os.path.realpath(os.path.join(filestore_root, rel))
                fs_real = os.path.realpath(filestore_root)
                if not target.startswith(fs_real + os.sep):
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with zf.open(info, "r") as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst, length=512 * 1024)
                has_filestore = True

    if not dump_file or not os.path.isfile(dump_file):
        raise RuntimeError("El archivo ZIP no contiene un 'dump.sql' ni un archivo '.dump' en su raíz.")

    return dump_file, (filestore_root if has_filestore else None)


def _is_pg_custom_dump(filepath: str) -> bool:
    try:
        with open(filepath, "rb") as f:
            return f.read(5) == b"PGDMP"
    except OSError:
        return False


def _detect_odoo_data_dir(client: docker.DockerClient, odoo_container) -> str:
    try:
        exec_id = client.api.exec_create(
            odoo_container.id,
            ["sh", "-c", "grep -E '^\\s*data_dir\\s*=' /etc/odoo/odoo.conf 2>/dev/null | head -n 1"],
            stdout=True,
            stderr=False,
        )["Id"]
        out = client.api.exec_start(exec_id).decode("utf-8", errors="replace").strip()
        if "=" in out:
            val = out.split("=", 1)[1].strip()
            if val.startswith("/"):
                return val.rstrip("/")
    except Exception:
        pass
    return "/var/lib/odoo"


def _find_target_odoo_container(client: docker.DockerClient, target_db: str, preferred_name: str = ""):
    if preferred_name:
        try:
            c = client.containers.get(preferred_name)
            if c.status == "running":
                return c
        except Exception:
            return None

    candidates = []
    for c in client.containers.list(filters={"status": "running"}):
        image_str = str((c.attrs.get("Config") or {}).get("Image") or c.attrs.get("Image") or "").lower()
        name_l = c.name.lower()
        if "odoo" in image_str or "odoo" in name_l:
            if "postgres" not in name_l and "sos_cloud_panel" not in name_l:
                candidates.append(c)

    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]

    # Preferir el contenedor cuyo odoo.conf mencione target_db o cuyo filestore ya tenga target_db
    for c in candidates:
        try:
            exec_id = client.api.exec_create(
                c.id,
                ["sh", "-c", "cat /etc/odoo/odoo.conf 2>/dev/null"],
                stdout=True,
                stderr=False,
            )["Id"]
            conf = client.api.exec_start(exec_id).decode("utf-8", errors="replace")
            if re.search(rf"^\s*db_name\s*=\s*{re.escape(target_db)}\b", conf, re.MULTILINE):
                return c
            m_flt = re.search(r"^\s*dbfilter\s*=\s*(.+)$", conf, re.MULTILINE)
            if m_flt:
                pat = m_flt.group(1).strip()
                if pat and pat not in (".*", "^.*$"):
                    try:
                        if re.search(pat, target_db):
                            return c
                    except re.error:
                        pass
        except Exception:
            continue

    return None


def _restore_filestore_to_container(
    client: docker.DockerClient,
    odoo_container,
    target_db: str,
    filestore_src_dir: str,
    overwrite: bool,
    tmp_dir: str,
) -> Tuple[bool, str]:
    data_dir = _detect_odoo_data_dir(client, odoo_container)
    dest_dir = f"{data_dir}/filestore/{target_db}"

    prep_cmd = f'mkdir -p "{dest_dir}"'
    if overwrite:
        prep_cmd = f'mkdir -p "{dest_dir}" && find "{dest_dir}" -mindepth 1 -maxdepth 1 -exec rm -rf {{}} +'

    exec_id = client.api.exec_create(odoo_container.id, ["sh", "-c", prep_cmd], user="root", stdout=True, stderr=True)["Id"]
    client.api.exec_start(exec_id)
    if (client.api.exec_inspect(exec_id).get("ExitCode") or 0) != 0:
        return False, f"No se pudo preparar {dest_dir} en {odoo_container.name}"

    tar_path = os.path.join(tmp_dir, "filestore.tar")
    file_count = 0
    with tarfile.open(tar_path, "w") as tf:
        for root, _dirs, files in os.walk(filestore_src_dir):
            for fname in files:
                full_p = os.path.join(root, fname)
                if os.path.islink(full_p) or not os.path.isfile(full_p):
                    continue
                rel_p = os.path.relpath(full_p, filestore_src_dir).replace("\\", "/")
                tf.add(full_p, arcname=rel_p)
                file_count += 1

    with open(tar_path, "rb") as tar_f:
        ok_put = odoo_container.put_archive(dest_dir, tar_f)
    if not ok_put:
        return False, f"put_archive falló al copiar filestore en {odoo_container.name}:{dest_dir}"

    chown_id = client.api.exec_create(
        odoo_container.id,
        ["sh", "-c", f'chown -R odoo:odoo "{dest_dir}" 2>/dev/null || true'],
        user="root",
        stdout=True,
        stderr=True,
    )["Id"]
    client.api.exec_start(chown_id)
    return True, f"Filestore restaurado en {odoo_container.name}:{dest_dir} ({file_count} archivos)"


def _validate_rclone_remote_and_path(remote: str, rel_path: str = "") -> Tuple[str, str]:
    rem = str(remote or "").strip()
    if not rem:
        raise ValueError("No se especificó un remoto rclone.")
    if not rem.endswith(":"):
        rem += ":"
    available = list_rclone_remotes()
    if available and rem not in available:
        raise ValueError(f"El remoto rclone '{rem}' no está configurado en el servidor.")
    if rem.startswith("-") or any(c in rem for c in ("\n", "\r", "\x00")):
        raise ValueError("Nombre de remoto rclone inválido.")

    clean_rel = str(rel_path or "").strip().replace("\\", "/").strip("/")
    if clean_rel:
        parts = clean_rel.split("/")
        if any(p in ("", ".", "..") for p in parts) or clean_rel.startswith("-") or any(c in clean_rel for c in ("\n", "\r", "\x00")):
            raise ValueError("Ruta remota rclone inválida.")
    return rem, clean_rel


def _parse_iso_mtime(val: str) -> int:
    s = str(val or "").strip()
    if not s:
        return 0
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return int(datetime.fromisoformat(s).timestamp())
    except Exception:
        return 0


def list_rclone_backup_files(remote: str = "", base_path: str = "") -> Dict[str, Any]:
    if not shutil.which("rclone"):
        raise RuntimeError("El binario 'rclone' no está disponible en el contenedor.")

    policy = get_backup_policy(mask_secrets=False)
    rem_in = (remote or policy.get("rclone_remote") or "").strip()
    if not rem_in:
        remotes = list_rclone_remotes()
        if remotes:
            rem_in = remotes[0]
    if not rem_in:
        raise RuntimeError("No hay ningún remoto rclone configurado.")

    bp_in = (base_path if base_path != "" else (policy.get("rclone_base_path") or "Backup/sos_cloud_panel")).strip()
    rem, clean_bp = _validate_rclone_remote_and_path(rem_in, bp_in)
    target_dir = f"{rem}{clean_bp}" if clean_bp else rem

    res = subprocess.run(
        _resolve_rclone_cmd_base() + ["lsjson", "--recursive", "--files-only", "--no-mimetype", "--fast-list", target_dir],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "").strip()
        if "directory not found" in err.lower() or "not found" in err.lower():
            return {"remote": rem, "base_path": clean_bp, "files": [], "total_mb": 0.0}
        raise RuntimeError(f"Error listando '{target_dir}': {err[:220]}")

    try:
        raw_items = json.loads(res.stdout or "[]")
    except Exception as exc:
        raise RuntimeError(f"Respuesta inválida de rclone lsjson: {exc}")

    items: List[Dict[str, Any]] = []
    for entry in raw_items:
        if entry.get("IsDir"):
            continue
        rel = str(entry.get("Path") or entry.get("Name") or "").replace("\\", "/").strip("/")
        fname = os.path.basename(rel)
        if not fname or fname.endswith(".manifest.json") or not has_allowed_backup_extension(fname):
            continue
        parts = rel.split("/")
        if len(parts) >= 3:
            server_slug = parts[-3]
            db_name = parts[-2]
        elif len(parts) == 2:
            server_slug = ""
            db_name = parts[-2]
        else:
            server_slug = ""
            m_db = re.match(r"^([A-Za-z0-9_.\-]+?)_\d{4}-\d{2}-\d{2}", fname)
            db_name = m_db.group(1) if m_db else split_backup_extension(fname)[0]

        size_bytes = int(entry.get("Size") or 0)
        low = fname.lower()
        if low.endswith(".zip") or low.endswith(".zip.age"):
            fmt_kind = "zip"
        elif low.endswith(".dump") or low.endswith(".dump.age"):
            fmt_kind = "dump"
        elif low.endswith(".sql") or low.endswith(".sql.age"):
            fmt_kind = "sql"
        else:
            fmt_kind = "other"

        items.append({
            "remote": rem,
            "base_path": clean_bp,
            "rel_path": rel,
            "server_slug": server_slug,
            "db_name": db_name,
            "filename": fname,
            "size_mb": round(size_bytes / (1024 * 1024), 2),
            "mtime": _parse_iso_mtime(entry.get("ModTime") or ""),
            "encrypted": low.endswith(".age"),
            "format": fmt_kind,
        })

    items.sort(key=lambda x: x["mtime"], reverse=True)
    total_mb = round(sum(f["size_mb"] for f in items), 2)
    return {"remote": rem, "base_path": clean_bp, "files": items, "total_mb": total_mb}


def _download_rclone_file(remote: str, base_path: str, rel_path: str, dest_dir: str) -> str:
    if not shutil.which("rclone"):
        raise RuntimeError("El binario 'rclone' no está disponible en el contenedor.")
    rem, clean_bp = _validate_rclone_remote_and_path(remote, base_path)
    _, clean_rel = _validate_rclone_remote_and_path(rem, rel_path)
    if not clean_rel:
        raise RuntimeError("Ruta del archivo remoto vacía.")
    fname = sanitize_backup_filename(os.path.basename(clean_rel))
    if not fname or not has_allowed_backup_extension(fname):
        raise RuntimeError("Extensión de archivo remoto no permitida.")

    full_remote = f"{rem}{clean_bp}/{clean_rel}" if clean_bp else f"{rem}{clean_rel}"
    dest_path = os.path.join(dest_dir, fname)

    res = subprocess.run(
        _resolve_rclone_cmd_base() + [
            "copyto",
            full_remote,
            dest_path,
            "--retries", "4",
            "--low-level-retries", "8",
            "--retries-sleep", "10s",
        ],
        capture_output=True,
        text=True,
        timeout=3600,
        check=False,
    )
    if res.returncode != 0 or not os.path.isfile(dest_path) or os.path.getsize(dest_path) == 0:
        err = (res.stderr or res.stdout or "").strip()
        raise RuntimeError(f"Error descargando desde rclone ({full_remote}): {err[:220]}")
    return dest_path


def _execute_restore_job(
    job_id: str,
    src_path: str,
    source_label: str,
    target_db: str,
    pg_container: str,
    overwrite: bool,
    restore_filestore: bool,
    odoo_container_name: str,
    neutralize: bool,
    age_private_key: str,
    rclone_remote: str = "",
    rclone_base_path: str = "",
    rclone_rel_path: str = "",
) -> None:
    tmp_dir = tempfile.mkdtemp(prefix="sos_restore_")
    t0 = time.perf_counter()
    try:
        _set_restore_state(step="validating", detail="Conectando a PostgreSQL y validando destino...")
        inst = legacy_backups._resolve_pg_instance(target_db, pg_container)
        client = docker.from_env()
        target_pg_cname = (inst or {}).get("container_name") or pg_container
        pg_obj = legacy_backups._find_postgres_container(client, target_pg_cname)
        if not pg_obj:
            raise RuntimeError("No se encontró contenedor PostgreSQL activo.")

        pg_user = (inst or {}).get("user") or discovery.PG_USER
        pg_password = (inst or {}).get("password") if inst is not None else discovery.PG_PASSWORD

        # Verificar si la BD ya existe
        safe_lit = target_db.replace("'", "''")
        code_ex, out_ex = _exec_pg_simple(
            client, pg_obj.id, pg_user, pg_password, "postgres",
            f"SELECT 1 FROM pg_database WHERE datname = '{safe_lit}';",
        )
        db_exists = (code_ex == 0 and out_ex.strip() == "1")
        if db_exists and not overwrite:
            raise RuntimeError(f"La base de datos '{target_db}' ya existe y la opción de sobreescribir no está activada.")

        work_file = src_path
        if rclone_remote and rclone_rel_path:
            _set_restore_state(step="downloading", detail=f"Descargando {os.path.basename(rclone_rel_path)} desde {rclone_remote} (rclone)...")
            work_file = _download_rclone_file(rclone_remote, rclone_base_path, rclone_rel_path, tmp_dir)

        if work_file.lower().endswith(".age"):
            _set_restore_state(step="decrypting", detail="Descifrando backup con clave privada age...")
            work_file = _decrypt_file_with_age(work_file, age_private_key, tmp_dir)

        filestore_dir: Optional[str] = None
        if work_file.lower().endswith(".zip"):
            _set_restore_state(step="extracting", detail="Extrayendo dump SQL y filestore del archivo ZIP...")
            extract_dir = os.path.join(tmp_dir, "unzipped")
            os.makedirs(extract_dir, exist_ok=True)
            dump_path, filestore_dir = _safe_extract_odoo_zip(work_file, extract_dir, extract_filestore=restore_filestore)
        else:
            dump_path = work_file

        is_custom = _is_pg_custom_dump(dump_path)

        safe_ident = '"' + target_db.replace('"', '""') + '"'
        if db_exists:
            _set_restore_state(step="preparing_db", detail=f"Cerrando conexiones y recreando BD '{target_db}'...")
            _exec_pg_simple(
                client, pg_obj.id, pg_user, pg_password, "postgres",
                f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{safe_lit}' AND pid <> pg_backend_pid();",
            )
            c_drop, o_drop = _exec_pg_simple(
                client, pg_obj.id, pg_user, pg_password, "postgres",
                f"DROP DATABASE IF EXISTS {safe_ident};",
            )
            if c_drop != 0:
                raise RuntimeError(f"No se pudo eliminar la BD existente '{target_db}': {o_drop[:180]}")
        else:
            _set_restore_state(step="preparing_db", detail=f"Creando base de datos '{target_db}'...")

        c_cr, o_cr = _exec_pg_simple(
            client, pg_obj.id, pg_user, pg_password, "postgres",
            f"CREATE DATABASE {safe_ident} ENCODING 'UTF8' TEMPLATE template0;",
        )
        if c_cr != 0:
            raise RuntimeError(f"No se pudo crear la BD '{target_db}': {o_cr[:180]}")

        _set_restore_state(
            step="restoring_db",
            detail=f"Importando datos en '{target_db}' ({'pg_restore' if is_custom else 'psql'})...",
        )
        if is_custom:
            cmd = ["pg_restore", "-U", pg_user, "-d", target_db, "--no-owner", "--no-privileges"]
        else:
            cmd = ["psql", "-U", pg_user, "-d", target_db, "-q"]
        _stream_file_to_pg_exec(client, pg_obj.id, cmd, pg_password, dump_path)

        if neutralize:
            _set_restore_state(step="neutralizing", detail="Neutralizando crons y servidores de correo...")
            neut_sql = (
                "UPDATE ir_cron SET active = false; "
                "UPDATE ir_mail_server SET active = false; "
                "INSERT INTO ir_config_parameter (key, value, create_uid, write_uid, create_date, write_date) "
                "VALUES ('database.is_neutralized', 'True', 1, 1, NOW(), NOW()) "
                "ON CONFLICT (key) DO UPDATE SET value = 'True', write_date = NOW();"
            )
            _exec_pg_simple(client, pg_obj.id, pg_user, pg_password, target_db, neut_sql)

        fs_note = ""
        if restore_filestore and filestore_dir and os.path.isdir(filestore_dir):
            _set_restore_state(step="restoring_filestore", detail="Restaurando archivos del filestore en el contenedor Odoo...")
            odoo_c = _find_target_odoo_container(client, target_db, odoo_container_name)
            if odoo_c is not None:
                fs_ok, fs_msg = _restore_filestore_to_container(client, odoo_c, target_db, filestore_dir, overwrite, tmp_dir)
                fs_note = f" • {fs_msg}" if fs_ok else f" • Aviso filestore: {fs_msg}"
            else:
                fs_note = " • Aviso: filestore omitido (no se detectó contenedor Odoo destino; seleccione uno manualmente si lo requiere)"

        _set_restore_state(step="verifying", detail="Verificando integridad de la base restaurada...")
        check_sql = (
            "SELECT json_build_object("
            "'mods', (SELECT COUNT(*) FROM ir_module_module WHERE state='installed'),"
            "'users', (SELECT COUNT(*) FROM res_users WHERE active=true),"
            "'companies', (SELECT COUNT(*) FROM res_company)"
            ");"
        )
        v_code, v_out = _exec_pg_simple(client, pg_obj.id, pg_user, pg_password, target_db, check_sql)
        elapsed = round(time.perf_counter() - t0, 1)
        summary_str = ""
        if v_code == 0 and v_out:
            try:
                stats = json.loads(v_out.splitlines()[-1])
                summary_str = f" ({stats.get('mods', 0)} módulos, {stats.get('users', 0)} usuarios, {stats.get('companies', 0)} empresas)"
            except Exception:
                pass

        final_detail = f"Restauración completada en {elapsed}s en '{target_db}'{summary_str}{fs_note}"
        if neutralize:
            final_detail += " • Neutralizada"
        _set_restore_state(
            running=False,
            step="done",
            detail=final_detail,
            ok=True,
            error="",
            finished_at=int(time.time()),
        )
        _logger.info("Restauración OK [%s] %s -> %s: %s", job_id, source_label, target_db, final_detail)
    except Exception as exc:
        err_msg = str(exc)
        _logger.error("Fallo restauración [%s] %s -> %s: %s", job_id, source_label, target_db, err_msg)
        _set_restore_state(
            running=False,
            step="failed",
            detail=f"Error restaurando '{target_db}'",
            ok=False,
            error=err_msg[:400],
            finished_at=int(time.time()),
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        _restore_lock.release()


def trigger_async_restore(
    src_path: str,
    source_label: str,
    target_db: str,
    pg_container: str = "",
    overwrite: bool = False,
    restore_filestore: bool = True,
    odoo_container_name: str = "",
    neutralize: bool = False,
    age_private_key: str = "",
    rclone_remote: str = "",
    rclone_base_path: str = "",
    rclone_rel_path: str = "",
) -> Tuple[bool, str]:
    if not _restore_lock.acquire(blocking=False):
        return False, "Ya hay una restauración en ejecución. Espere a que finalice."
    job_id = secrets.token_hex(4)
    _set_restore_state(
        running=True,
        job_id=job_id,
        source=source_label,
        target_db=target_db,
        pg_container=pg_container,
        step="starting",
        detail=f"Iniciando restauración de {source_label} en '{target_db}'...",
        ok=None,
        error="",
        started_at=int(time.time()),
        finished_at=0,
    )
    threading.Thread(
        target=_execute_restore_job,
        kwargs={
            "job_id": job_id,
            "src_path": src_path,
            "source_label": source_label,
            "target_db": target_db,
            "pg_container": pg_container,
            "overwrite": overwrite,
            "restore_filestore": restore_filestore,
            "odoo_container_name": odoo_container_name,
            "neutralize": neutralize,
            "age_private_key": age_private_key,
            "rclone_remote": rclone_remote,
            "rclone_base_path": rclone_base_path,
            "rclone_rel_path": rclone_rel_path,
        },
        name=f"sos-restore-{job_id}",
        daemon=True,
    ).start()
    return True, job_id
