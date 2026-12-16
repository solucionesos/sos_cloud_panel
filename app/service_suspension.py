"""Suspensión y reactivación de servicios Odoo en 1 clic sin detener Docker.

Combina dos capas reversibles e independientes por cliente (sin afectar otros
clientes que compartan el mismo contenedor Docker o PostgreSQL):
  1. Bloqueo por dominio en Nginx (página corporativa 503 manteniendo
     `/.well-known/acme-challenge/` libre para renovaciones SSL de Certbot),
     validado con `nginx -t` y rollback automático ante cualquier error.
  2. Pausa opcional de tareas programadas (`ir_cron`) de esa base de datos,
     guardando los IDs exactos activos antes de suspender para restaurarlos
     intactos al reactivar (los backups `pg_dump` siguen funcionando normal).
"""
import html
import json
import os
import re
import sqlite3
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import psycopg2
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

import audit
import branding
import discovery
import rbac

router = APIRouter()

DB_PATH = os.environ.get("SOS_PANEL_DB_PATH", "/app/data/sos_panel.db")
SUSPEND_MARKER = "# SOS_SUSPEND_MANAGED"
SNIPPET_PATH = "/etc/nginx/snippets/sos_suspended_site.conf"
HTML_DIR = "/var/www/sos_suspended"
HTML_PATH = f"{HTML_DIR}/index.html"

DOMAIN_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")
DB_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{1,128}$")


def _get_conn() -> sqlite3.Connection:
    parent = os.path.dirname(DB_PATH)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS service_suspensions (
                db_name TEXT PRIMARY KEY,
                domain TEXT NOT NULL DEFAULT '',
                pg_container TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL DEFAULT '',
                nginx_blocked INTEGER NOT NULL DEFAULT 0,
                nginx_file TEXT NOT NULL DEFAULT '',
                crons_paused INTEGER NOT NULL DEFAULT 0,
                paused_cron_ids_json TEXT NOT NULL DEFAULT '[]',
                suspended_at TEXT NOT NULL,
                suspended_by TEXT NOT NULL DEFAULT 'admin'
            )
            """
        )
        conn.commit()


init_db()


def _nsenter_run(args: List[str], input_bytes: Optional[bytes] = None, timeout: int = 15) -> subprocess.CompletedProcess:
    cmd = ["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "--"] + args
    return subprocess.run(
        cmd,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def _host_read_file(path: str) -> bytes:
    res = _nsenter_run(["cat", path])
    if res.returncode != 0:
        raise RuntimeError(f"No se pudo leer {path}: {res.stderr.decode('utf-8', 'ignore').strip()}")
    return res.stdout


def _host_write_file(path: str, data: bytes) -> None:
    res = _nsenter_run(["tee", path], input_bytes=data)
    if res.returncode != 0:
        raise RuntimeError(f"No se pudo escribir {path}: {res.stderr.decode('utf-8', 'ignore').strip()}")


def _normalize_domain(raw: str) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    if "://" in val:
        parsed = urlparse(val)
        val = (parsed.hostname or "").strip()
    else:
        val = val.split("/")[0].split(":")[0].strip()
    return val.lower()


def _render_suspended_html() -> bytes:
    b = branding.get_brand_config()
    name = html.escape(b.get("name", "Soluciones Open Source"))
    primary = html.escape(b.get("primary", "#E17726"))
    secondary = html.escape(b.get("secondary", "#51344D"))
    secondary_dark = html.escape(b.get("secondary_dark", "#3b2438"))
    page = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Servicio Temporalmente Suspendido | {name}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; }}
  body {{ min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 1.5rem;
         background: linear-gradient(135deg, {secondary_dark} 0%, {secondary} 100%); color: #2e1f14; }}
  .card {{ background: #fff; max-width: 520px; width: 100%; border-radius: 18px; padding: 2.2rem 2rem;
           box-shadow: 0 24px 60px rgba(0,0,0,0.35); border-top: 5px solid {primary}; text-align: center; }}
  .badge {{ display: inline-block; background: #fee2e2; color: #991b1b; font-size: 0.76rem; font-weight: 700;
            padding: 0.3rem 0.85rem; border-radius: 99px; letter-spacing: 0.04em; text-transform: uppercase; margin-bottom: 1rem; }}
  h1 {{ font-size: 1.45rem; color: {secondary}; margin-bottom: 0.75rem; }}
  p {{ font-size: 0.94rem; line-height: 1.6; color: #5b524b; margin-bottom: 1.15rem; }}
  .info {{ background: #f8f5f2; border: 1px solid #e6dfd9; border-radius: 12px; padding: 0.95rem 1.1rem;
           font-size: 0.84rem; color: #473d36; margin-bottom: 1.3rem; }}
  .footer {{ font-size: 0.78rem; color: #8c827a; border-top: 1px solid #efeae5; padding-top: 0.95rem; }}
  .footer strong {{ color: {secondary}; }}
</style>
</head>
<body>
  <div class="card">
    <div class="badge">Servicio Suspendido</div>
    <h1>Esta instancia se encuentra temporalmente inactiva</h1>
    <p>El acceso a este servicio Odoo ha sido suspendido temporalmente por el administrador de infraestructura.</p>
    <div class="info">
      Tus datos y respaldos permanecen intactos y protegidos. Para reactivar el servicio, por favor comunícate con nuestro equipo de soporte o administración.
    </div>
    <div class="footer">Infraestructura administrada por <strong>{name}</strong></div>
  </div>
</body>
</html>
"""
    return page.encode("utf-8")


def _ensure_nginx_suspension_assets() -> None:
    _nsenter_run(["mkdir", "-p", HTML_DIR, "/etc/nginx/snippets"])
    _host_write_file(HTML_PATH, _render_suspended_html())
    snippet = f"""# Managed by SOS Cloud Control Panel — Service Suspension Snippet
error_page 503 @sos_suspended_page;
location @sos_suspended_page {{
    if ($request_method !~ ^(GET|HEAD)$) {{
        default_type application/json;
        return 503 '{{"error":"service_suspended","message":"Servicio temporalmente suspendido. Contacte a soporte."}}';
    }}
    root {HTML_DIR};
    rewrite ^ /index.html break;
    internal;
}}
set $sos_suspend_block 1;
if ($request_uri ~* "^/\\.well-known/acme-challenge/") {{
    set $sos_suspend_block 0;
}}
if ($sos_suspend_block = 1) {{
    return 503;
}}
"""
    _host_write_file(SNIPPET_PATH, snippet.encode("utf-8"))


def _find_nginx_site_file(domain: str) -> Optional[str]:
    """Busca en /etc/nginx/sites-enabled el archivo que declara `server_name ... <domain>`."""
    res = _nsenter_run(["ls", "-1", "/etc/nginx/sites-enabled"])
    if res.returncode != 0:
        return None
    entries = [line.strip() for line in res.stdout.decode("utf-8", "ignore").splitlines() if line.strip()]
    for name in entries:
        full = f"/etc/nginx/sites-enabled/{name}"
        try:
            content = _host_read_file(full).decode("utf-8", "ignore")
        except Exception:
            continue
        for line in content.splitlines():
            stripped = line.strip()
            if stripped.startswith("#") or not stripped.startswith("server_name"):
                continue
            tokens = re.split(r"[\s;]+", stripped)
            if domain in [t.lower() for t in tokens[1:]]:
                # Resolver symlink para editar el archivo real si está en sites-available
                rl = _nsenter_run(["readlink", "-f", full])
                if rl.returncode == 0 and rl.stdout.decode("utf-8", "ignore").strip():
                    return rl.stdout.decode("utf-8", "ignore").strip()
                return full
    return None


def _inject_suspension_in_nginx_text(text: str, domain: str) -> Tuple[str, int]:
    """Inserta el include del snippet en bloques server {} que correspondan al dominio.
    Omite bloques que solo son redirección HTTP->HTTPS (return 301).
    """
    lines = text.splitlines(keepends=True)
    # Identificar rangos de bloques server { ... }
    blocks: List[Tuple[int, int]] = []
    in_server = False
    depth = 0
    start_idx = 0
    for idx, line in enumerate(lines):
        code = line.split("#", 1)[0]
        if not in_server and re.search(r"\bserver\s*\{", code):
            in_server = True
            start_idx = idx
            depth = code.count("{") - code.count("}")
            if depth <= 0:
                blocks.append((start_idx, idx))
                in_server = False
        elif in_server:
            depth += code.count("{") - code.count("}")
            if depth <= 0:
                blocks.append((start_idx, idx))
                in_server = False

    insert_after: List[int] = []
    for b_start, b_end in blocks:
        block_lines = lines[b_start : b_end + 1]
        block_str = "".join(block_lines)
        if SUSPEND_MARKER in block_str:
            continue
        # Verificar si este server block declara el dominio
        sn_line_idx = None
        for rel_i, bl in enumerate(block_lines):
            st = bl.strip()
            if st.startswith("#") or not st.startswith("server_name"):
                continue
            tokens = re.split(r"[\s;]+", st)
            if domain in [t.lower() for t in tokens[1:]]:
                sn_line_idx = b_start + rel_i
                break
        if sn_line_idx is None:
            continue
        # Omitir bloques que son puramente redirect HTTP -> HTTPS (sin proxy_pass ni ssl)
        if "return 301 https://" in block_str and "proxy_pass" not in block_str and "ssl_certificate" not in block_str:
            continue
        insert_after.append(sn_line_idx)

    if not insert_after:
        return text, 0

    for target_idx in reversed(insert_after):
        indent_match = re.match(r"^(\s*)", lines[target_idx])
        indent = indent_match.group(1) if indent_match else "    "
        inject_line = f"{indent}include {SNIPPET_PATH}; {SUSPEND_MARKER}\n"
        lines.insert(target_idx + 1, inject_line)
    return "".join(lines), len(insert_after)


def _remove_suspension_from_nginx_text(text: str) -> Tuple[str, int]:
    lines = text.splitlines(keepends=True)
    kept = [ln for ln in lines if SUSPEND_MARKER not in ln]
    removed = len(lines) - len(kept)
    return "".join(kept), removed


def _nginx_test_and_reload() -> Tuple[bool, str]:
    test_res = _nsenter_run(["nginx", "-t"])
    if test_res.returncode != 0:
        err = (test_res.stderr or test_res.stdout).decode("utf-8", "ignore").strip()
        return False, f"nginx -t falló: {err}"
    rel_res = _nsenter_run(["nginx", "-s", "reload"])
    if rel_res.returncode != 0:
        err = (rel_res.stderr or rel_res.stdout).decode("utf-8", "ignore").strip()
        return False, f"nginx reload falló: {err}"
    return True, "Nginx recargado correctamente."


def _get_pg_conn_for_db(db_name: str, pg_container: str = ""):
    instances = discovery.discover_postgres_instances()
    selected = None
    if pg_container:
        for inst in instances:
            if inst.get("container") == pg_container:
                selected = inst
                break
    if not selected and instances:
        selected = instances[0]
    if selected:
        return discovery._get_pg_conn(
            dbname=db_name,
            host=selected.get("host"),
            port=selected.get("port"),
            user=selected.get("user"),
            password=selected.get("password"),
        )
    return discovery._get_pg_conn(dbname=db_name)


def _pause_odoo_crons(db_name: str, pg_container: str = "") -> Tuple[bool, List[int], str]:
    try:
        with _get_pg_conn_for_db(db_name, pg_container) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='ir_cron'"
                )
                if not cur.fetchone():
                    return False, [], "La BD no tiene tabla ir_cron."
                cur.execute("SELECT id FROM ir_cron WHERE active = true ORDER BY id")
                ids = [int(r[0]) for r in cur.fetchall()]
                if ids:
                    cur.execute("UPDATE ir_cron SET active = false WHERE id = ANY(%s)", (ids,))
                conn.commit()
        return True, ids, f"{len(ids)} cron(s) pausados."
    except Exception as exc:
        return False, [], f"No se pudieron pausar crons: {exc}"


def _restore_odoo_crons(db_name: str, cron_ids: List[int], pg_container: str = "") -> Tuple[bool, str]:
    if not cron_ids:
        return True, "Sin crons por restaurar."
    try:
        with _get_pg_conn_for_db(db_name, pg_container) as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE ir_cron SET active = true WHERE id = ANY(%s)", (cron_ids,))
                restored = cur.rowcount
                conn.commit()
        return True, f"{restored} cron(s) restaurados."
    except Exception as exc:
        return False, f"No se pudieron restaurar crons: {exc}"


def get_suspensions_map() -> Dict[str, Dict[str, Any]]:
    with _get_conn() as conn:
        rows = conn.execute("SELECT * FROM service_suspensions").fetchall()
    result: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        item = dict(r)
        try:
            item["paused_cron_ids"] = json.loads(item.get("paused_cron_ids_json") or "[]")
        except Exception:
            item["paused_cron_ids"] = []
        item.pop("paused_cron_ids_json", None)
        item["nginx_blocked"] = bool(item.get("nginx_blocked"))
        item["crons_paused"] = bool(item.get("crons_paused"))
        result[item["db_name"]] = item
    return result


# ==================== API ROUTES ====================

@router.get("/api/services/suspensions")
async def list_suspensions(request: Request):
    rbac.require_admin(request)
    return JSONResponse({"ok": True, "data": get_suspensions_map()})


@router.post("/api/services/suspend")
async def suspend_service(request: Request):
    rbac.require_admin(request)
    body = await request.json()
    db_name = str(body.get("db_name") or "").strip()
    if not DB_NAME_RE.match(db_name):
        raise HTTPException(status_code=400, detail="Nombre de base de datos inválido.")

    domain = _normalize_domain(str(body.get("domain") or ""))
    pg_container = str(body.get("pg_container") or "").strip()
    pause_crons = bool(body.get("pause_crons", True))
    reason = str(body.get("reason") or "Suspensión administrativa").strip()[:300]

    # Anti-lockout: nunca permitir suspender el dominio del propio panel
    panel_domain = _normalize_domain(branding.get_brand_config().get("panel_domain", ""))
    if domain and panel_domain and domain == panel_domain:
        raise HTTPException(
            status_code=400,
            detail=f"Bloqueo de seguridad: no se puede suspender el dominio del propio panel ({panel_domain}).",
        )
    if domain and not DOMAIN_RE.match(domain):
        raise HTTPException(status_code=400, detail=f"Dominio inválido: '{domain}'.")

    nginx_blocked = False
    nginx_file = ""
    notes: List[str] = []

    if domain:
        site_file = _find_nginx_site_file(domain)
        if not site_file:
            raise HTTPException(
                status_code=404,
                detail=f"No se encontró configuración Nginx en /etc/nginx/sites-enabled para el dominio '{domain}'.",
            )
        _ensure_nginx_suspension_assets()
        orig_bytes = _host_read_file(site_file)
        orig_text = orig_bytes.decode("utf-8", "ignore")
        new_text, count = _inject_suspension_in_nginx_text(orig_text, domain)
        if count > 0:
            _host_write_file(site_file, new_text.encode("utf-8"))
            ok_ng, msg_ng = _nginx_test_and_reload()
            if not ok_ng:
                # Rollback automático
                _host_write_file(site_file, orig_bytes)
                _nginx_test_and_reload()
                raise HTTPException(status_code=500, detail=f"Error aplicando bloqueo Nginx (rollback ejecutado): {msg_ng}")
            nginx_blocked = True
            nginx_file = site_file
            notes.append(f"Nginx bloqueado ({domain})")
        elif SUSPEND_MARKER in orig_text:
            nginx_blocked = True
            nginx_file = site_file
            notes.append(f"Nginx ya estaba bloqueado ({domain})")
        else:
            raise HTTPException(
                status_code=400,
                detail=f"Se encontró {site_file}, pero no contenía un bloque server proxy/SSL válido para '{domain}'.",
            )

    crons_paused = False
    paused_ids: List[int] = []
    if pause_crons:
        ok_c, paused_ids, msg_c = _pause_odoo_crons(db_name, pg_container)
        crons_paused = ok_c
        notes.append(msg_c)

    if not nginx_blocked and not crons_paused:
        raise HTTPException(
            status_code=400,
            detail="Debe indicar un dominio Nginx válido o activar la pausa de crons para suspender el servicio.",
        )

    now_iso = datetime.now(timezone.utc).isoformat()
    with _get_conn() as conn:
        conn.execute(
            """
            INSERT INTO service_suspensions (
                db_name, domain, pg_container, reason, nginx_blocked, nginx_file,
                crons_paused, paused_cron_ids_json, suspended_at, suspended_by
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(db_name) DO UPDATE SET
                domain = excluded.domain,
                pg_container = excluded.pg_container,
                reason = excluded.reason,
                nginx_blocked = excluded.nginx_blocked,
                nginx_file = excluded.nginx_file,
                crons_paused = excluded.crons_paused,
                paused_cron_ids_json = excluded.paused_cron_ids_json,
                suspended_at = excluded.suspended_at,
                suspended_by = excluded.suspended_by
            """,
            (
                db_name,
                domain,
                pg_container,
                reason,
                1 if nginx_blocked else 0,
                nginx_file,
                1 if crons_paused else 0,
                json.dumps(paused_ids),
                now_iso,
                "admin",
            ),
        )
        conn.commit()

    audit.log_event(
        "service_suspend",
        target=db_name,
        details=f"Dominio: {domain or '-'} | {' ; '.join(notes)} | Motivo: {reason}",
        ip=request.client.host if request.client else "",
    )
    return JSONResponse(
        {
            "ok": True,
            "message": f"Servicio '{db_name}' suspendido. {' • '.join(notes)}",
            "data": get_suspensions_map().get(db_name),
        }
    )


@router.post("/api/services/reactivate")
async def reactivate_service(request: Request):
    rbac.require_admin(request)
    body = await request.json()
    db_name = str(body.get("db_name") or "").strip()
    if not DB_NAME_RE.match(db_name):
        raise HTTPException(status_code=400, detail="Nombre de base de datos inválido.")

    with _get_conn() as conn:
        row = conn.execute("SELECT * FROM service_suspensions WHERE db_name = ?", (db_name,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail=f"El servicio '{db_name}' no figura como suspendido.")

    rec = dict(row)
    notes: List[str] = []

    if rec.get("nginx_blocked") and rec.get("nginx_file"):
        site_file = rec["nginx_file"]
        try:
            orig_bytes = _host_read_file(site_file)
            orig_text = orig_bytes.decode("utf-8", "ignore")
            new_text, removed = _remove_suspension_from_nginx_text(orig_text)
            if removed > 0:
                _host_write_file(site_file, new_text.encode("utf-8"))
                ok_ng, msg_ng = _nginx_test_and_reload()
                if not ok_ng:
                    _host_write_file(site_file, orig_bytes)
                    _nginx_test_and_reload()
                    raise HTTPException(
                        status_code=500,
                        detail=f"Error reactivando Nginx (rollback ejecutado): {msg_ng}",
                    )
                notes.append(f"Nginx reactivado ({rec.get('domain')})")
            else:
                notes.append("Nginx ya estaba limpio")
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Error leyendo/actualizando Nginx: {exc}")

    if rec.get("crons_paused"):
        try:
            cron_ids = json.loads(rec.get("paused_cron_ids_json") or "[]")
        except Exception:
            cron_ids = []
        ok_c, msg_c = _restore_odoo_crons(db_name, cron_ids, rec.get("pg_container") or "")
        notes.append(msg_c)

    with _get_conn() as conn:
        conn.execute("DELETE FROM service_suspensions WHERE db_name = ?", (db_name,))
        conn.commit()

    audit.log_event(
        "service_reactivate",
        target=db_name,
        details=f"Dominio: {rec.get('domain') or '-'} | {' ; '.join(notes)}",
        ip=request.client.host if request.client else "",
    )
    return JSONResponse(
        {
            "ok": True,
            "message": f"Servicio '{db_name}' reactivado correctamente. {' • '.join(notes)}",
        }
    )
