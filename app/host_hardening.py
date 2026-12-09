"""Motor de Postura del Host y Auto-Fix Anti-Agentes IA:
- Vigía de puertos expuestos reales del host (nsenter -> ss -tulnpH, fallback psutil).
- Auditoría y Auto-Fix 1-Clic de OpenSSH (/etc/ssh/sshd_config + protección anti-lockout).
- Escáner inteligente de CVEs en imágenes Docker con Trivy (separando Corregibles vs EOL).
- Auto-Fix 1-Clic de imágenes Docker (docker compose pull / build --pull --no-cache + re-escaneo).
"""
import glob
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

import docker
import psutil

import storage

_logger = logging.getLogger("sos_hardening")
_trivy_lock = threading.Lock()
_autofix_lock = threading.Lock()
TRIVY_CACHE_KEY = "hardening_trivy_last_scan"
SAFE_SERVICE_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")

_autofix_state: Dict[str, Any] = {
    "running": False,
    "image": "",
    "strategy": "",
    "started_at": 0,
    "finished_at": 0,
    "last_ok": None,
    "last_message": "",
}

RISKY_PUBLIC_PORTS: Dict[int, str] = {
    21: "FTP sin cifrado",
    23: "Telnet sin cifrado",
    2375: "Docker API sin TLS (CRÍTICO)",
    3306: "MySQL/MariaDB expuesto públicamente",
    3389: "RDP expuesto",
    5432: "PostgreSQL expuesto públicamente",
    5433: "PostgreSQL alterno expuesto",
    5900: "VNC expuesto",
    6379: "Redis expuesto públicamente (CRÍTICO)",
    9200: "Elasticsearch expuesto públicamente",
    11211: "Memcached expuesto",
    27017: "MongoDB expuesto públicamente",
}

EXPECTED_PUBLIC_PORTS: Set[int] = {22, 80, 443}


def _proc_name(pid: Optional[int]) -> str:
    if not pid:
        return "-"
    try:
        return psutil.Process(pid).name()
    except Exception:
        return str(pid)


def _split_addr_port(raw: str) -> Tuple[str, int]:
    s = raw.strip()
    if s.startswith("[") and "]:" in s:
        host, p = s[1:].rsplit("]:", 1)
    elif ":" in s:
        host, p = s.rsplit(":", 1)
    else:
        return s, 0
    host = host.split("%", 1)[0]
    try:
        return host, int(p)
    except ValueError:
        return host, 0


def _scan_ports_via_host_ss() -> Optional[List[Dict[str, Any]]]:
    """Lee sockets en escucha directamente del network namespace del host (PID 1)."""
    cmd = ["nsenter", "-t", "1", "-m", "-n", "--", "ss", "-tulnpH"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=8, check=False)
        if res.returncode != 0:
            return None
    except Exception:
        return None

    items: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str, int]] = set()
    for line in (res.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].upper()
        if proto.startswith("TCP"):
            proto = "TCP"
        elif proto.startswith("UDP"):
            proto = "UDP"
        local_raw = parts[4]
        ip, port = _split_addr_port(local_raw)
        if port <= 0:
            continue
        key = (proto, ip, port)
        if key in seen:
            continue
        seen.add(key)

        proc_str = "-"
        pid_val = 0
        rest = " ".join(parts[6:]) if len(parts) > 6 else ""
        m_proc = re.search(r'\("([^"]+)",pid=(\d+)', rest)
        if m_proc:
            proc_str = m_proc.group(1)
            pid_val = int(m_proc.group(2))

        is_local = ip in ("127.0.0.1", "::1") or ip.startswith("127.")
        is_public = not is_local
        risk_reason = RISKY_PUBLIC_PORTS.get(port, "") if is_public else ""
        if is_public and risk_reason:
            risk = "critical"
        elif is_public and port not in EXPECTED_PUBLIC_PORTS:
            risk = "warning"
            risk_reason = "Puerto no estándar escuchando en interfaz pública"
        else:
            risk = "ok"

        items.append({
            "proto": proto,
            "address": ip or "*",
            "port": port,
            "pid": pid_val,
            "process": proc_str,
            "scope": "public" if is_public else "local",
            "risk": risk,
            "reason": risk_reason,
        })
    return items


def scan_exposed_ports() -> Dict[str, Any]:
    """Enumera puertos TCP/UDP en escucha del host y clasifica exposición pública vs local."""
    items = _scan_ports_via_host_ss()
    source = "host_ss"

    if items is None:
        source = "psutil"
        items = []
        seen: Set[Tuple[str, str, int]] = set()
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception as exc:
            return {"ok": False, "error": str(exc), "ports": [], "public_count": 0, "risky_count": 0}

        for c in conns:
            is_tcp = c.type == socket.SOCK_STREAM
            if is_tcp and c.status != psutil.CONN_LISTEN:
                continue
            if not c.laddr:
                continue
            ip = str(c.laddr.ip or "")
            port = int(c.laddr.port)
            proto = "TCP" if is_tcp else "UDP"
            key = (proto, ip, port)
            if key in seen:
                continue
            seen.add(key)

            is_local = ip in ("127.0.0.1", "::1") or ip.startswith("127.")
            is_public = not is_local
            risk_reason = RISKY_PUBLIC_PORTS.get(port, "") if is_public else ""
            if is_public and risk_reason:
                risk = "critical"
            elif is_public and port not in EXPECTED_PUBLIC_PORTS:
                risk = "warning"
                risk_reason = "Puerto no estándar escuchando en interfaz pública"
            else:
                risk = "ok"

            items.append({
                "proto": proto,
                "address": ip or "*",
                "port": port,
                "pid": c.pid or 0,
                "process": _proc_name(c.pid),
                "scope": "public" if is_public else "local",
                "risk": risk,
                "reason": risk_reason,
            })

    rank = {"critical": 0, "warning": 1, "ok": 2}
    items.sort(key=lambda x: (rank.get(x["risk"], 9), 0 if x["scope"] == "public" else 1, x["port"]))

    return {
        "ok": True,
        "source": source,
        "ports": items,
        "total_count": len(items),
        "public_count": sum(1 for x in items if x["scope"] == "public"),
        "risky_count": sum(1 for x in items if x["risk"] == "critical"),
        "warning_count": sum(1 for x in items if x["risk"] == "warning"),
    }


def _parse_sshd_directives() -> Tuple[Dict[str, str], List[str]]:
    files: List[str] = []
    main_cfg = "/hostfs/etc/ssh/sshd_config"
    if os.path.isfile(main_cfg):
        files.append(main_cfg)
    drop_ins = sorted(glob.glob("/hostfs/etc/ssh/sshd_config.d/*.conf"))
    ordered = drop_ins + files
    directives: Dict[str, str] = {}
    read_files: List[str] = []

    for fpath in ordered:
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                read_files.append(fpath.replace("/hostfs", ""))
                for raw in f:
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.lower().startswith("match "):
                        break
                    parts = line.split(None, 1)
                    if len(parts) == 2:
                        k = parts[0].strip().lower()
                        v = parts[1].strip()
                        if k not in directives:
                            directives[k] = v
        except Exception:
            continue
    return directives, read_files


def has_valid_ssh_authorized_keys() -> Tuple[bool, List[str]]:
    """Verifica que exista al menos una llave pública SSH configurada (protección anti-lockout)."""
    found_in: List[str] = []
    patterns = ["/hostfs/root/.ssh/authorized_keys", "/hostfs/home/*/.ssh/authorized_keys"]
    valid_prefixes = ("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-", "sk-ssh-ed25519")
    for pat in patterns:
        for path in glob.glob(pat):
            if not os.path.isfile(path):
                continue
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    for ln in f:
                        s = ln.strip()
                        if s and not s.startswith("#") and any(p in s for p in valid_prefixes):
                            found_in.append(path.replace("/hostfs", ""))
                            break
            except Exception:
                continue
    return bool(found_in), found_in


def audit_ssh_config() -> Dict[str, Any]:
    """Audita el endurecimiento de OpenSSH en el servidor host (0–100)."""
    directives, files = _parse_sshd_directives()
    has_keys, key_files = has_valid_ssh_authorized_keys()
    if not files:
        return {"ok": False, "score": 0, "checks": [], "files": [], "has_ssh_keys": has_keys, "key_files": key_files, "error": "No se encontró /etc/ssh/sshd_config"}

    checks: List[Dict[str, Any]] = []
    score = 0

    def add_check(key: str, title: str, status: str, pts: int, max_pts: int, current: str, rec: str):
        nonlocal score
        score += pts
        checks.append({
            "key": key,
            "title": title,
            "status": status,
            "points": f"{pts}/{max_pts}",
            "current": current,
            "recommendation": rec,
        })

    prl = directives.get("permitrootlogin", "prohibit-password (default)").lower()
    if prl == "no":
        add_check("PermitRootLogin", "Acceso SSH directo como root deshabilitado", "pass", 25, 25, prl, "Óptimo.")
    elif prl in ("prohibit-password", "without-password", "prohibit-password (default)"):
        add_check("PermitRootLogin", "Acceso root solo con llave (recomendable deshabilitar)", "warn", 15, 25, prl, "Configure 'PermitRootLogin no'.")
    else:
        add_check("PermitRootLogin", "Acceso SSH root con contraseña habilitado", "fail", 0, 25, prl, "CRÍTICO: Configure 'PermitRootLogin no'.")

    pa = directives.get("passwordauthentication", "yes (default)").lower()
    if pa == "no":
        add_check("PasswordAuthentication", "Autenticación SSH por contraseña deshabilitada", "pass", 25, 25, pa, "Óptimo (solo llaves SSH).")
    else:
        add_check("PasswordAuthentication", "Autenticación SSH por contraseña activa", "fail", 0, 25, pa, "Deshabilite contraseñas ('PasswordAuthentication no') si ya usa llaves SSH.")

    pep = directives.get("permitemptypasswords", "no (default)").lower()
    if pep.startswith("no"):
        add_check("PermitEmptyPasswords", "Contraseñas vacías bloqueadas", "pass", 15, 15, pep, "Óptimo.")
    else:
        add_check("PermitEmptyPasswords", "Contraseñas vacías permitidas", "fail", 0, 15, pep, "CRÍTICO: Configure 'PermitEmptyPasswords no'.")

    mat_raw = directives.get("maxauthtries", "6 (default)")
    try:
        mat_num = int(str(mat_raw).split()[0])
    except ValueError:
        mat_num = 6
    if mat_num <= 3:
        add_check("MaxAuthTries", "Límite estricto de intentos SSH por conexión", "pass", 15, 15, str(mat_raw), "Óptimo.")
    elif mat_num <= 5:
        add_check("MaxAuthTries", "Límite moderado de intentos SSH", "warn", 10, 15, str(mat_raw), "Recomendado: 'MaxAuthTries 3'.")
    else:
        add_check("MaxAuthTries", "Demasiados intentos por conexión SSH", "warn", 5, 15, str(mat_raw), "Reduzca a 'MaxAuthTries 3'.")

    x11 = directives.get("x11forwarding", "no (default)").lower()
    if x11.startswith("no"):
        add_check("X11Forwarding", "X11Forwarding deshabilitado", "pass", 10, 10, x11, "Óptimo.")
    else:
        add_check("X11Forwarding", "X11Forwarding habilitado innecesariamente", "warn", 0, 10, x11, "Configure 'X11Forwarding no'.")

    pka = directives.get("pubkeyauthentication", "yes (default)").lower()
    if pka.startswith("yes"):
        add_check("PubkeyAuthentication", "Autenticación por llave pública habilitada", "pass", 10, 10, pka, "Óptimo.")
    else:
        add_check("PubkeyAuthentication", "Autenticación por llave pública deshabilitada", "fail", 0, 10, pka, "Habilite 'PubkeyAuthentication yes'.")

    return {
        "ok": True,
        "score": min(100, score),
        "files": files,
        "has_ssh_keys": has_keys,
        "key_files": key_files,
        "checks": checks,
    }


def apply_ssh_hardening(disable_password_auth: bool = False) -> Tuple[bool, str]:
    """Aplica endurecimiento reversible de OpenSSH vía /etc/ssh/sshd_config.d/00-sos-hardening.conf con validación sshd -t."""
    if disable_password_auth:
        has_keys, _ = has_valid_ssh_authorized_keys()
        if not has_keys:
            return False, "BLOQUEADO (anti-lockout): No se detectó ninguna llave pública en authorized_keys. Agregue primero su llave SSH antes de desactivar contraseñas."

    lines = [
        "# Gestionado por SOS Panel — Hardening OpenSSH",
        "PermitRootLogin no",
        "PermitEmptyPasswords no",
        "MaxAuthTries 3",
        "X11Forwarding no",
        "PubkeyAuthentication yes",
    ]
    if disable_password_auth:
        lines.append("PasswordAuthentication no")
        lines.append("KbdInteractiveAuthentication no")

    content = "\n".join(lines) + "\n"
    dropin = "/etc/ssh/sshd_config.d/00-sos-hardening.conf"

    try:
        subprocess.run(["nsenter", "-t", "1", "-m", "-n", "--", "mkdir", "-p", "/etc/ssh/sshd_config.d"], capture_output=True, timeout=6, check=False)
        w = subprocess.run(
            ["nsenter", "-t", "1", "-m", "-n", "--", "tee", dropin],
            input=content,
            text=True,
            capture_output=True,
            timeout=8,
            check=False,
        )
        if w.returncode != 0:
            return False, f"No se pudo escribir {dropin}: {(w.stderr or '').strip()[:200]}"

        t = subprocess.run(["nsenter", "-t", "1", "-m", "-n", "--", "sshd", "-t"], capture_output=True, text=True, timeout=8, check=False)
        if t.returncode != 0:
            subprocess.run(["nsenter", "-t", "1", "-m", "-n", "--", "rm", "-f", dropin], capture_output=True, timeout=6, check=False)
            return False, f"sshd -t rechazó la configuración (rollback aplicado): {(t.stderr or '').strip()[:220]}"

        r = subprocess.run(
            ["nsenter", "-t", "1", "-m", "-n", "--", "sh", "-c", "systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || service ssh reload"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if r.returncode != 0:
            return False, f"Configuración guardada en {dropin}, pero falló reload de sshd: {(r.stderr or '').strip()[:200]}"

        mode_txt = "solo llaves SSH (contraseñas desactivadas)" if disable_password_auth else "PermitRootLogin=no, X11=no, MaxAuthTries=3 (contraseña conservada)"
        return True, f"OpenSSH endurecido y recargado correctamente ({mode_txt})."
    except Exception as exc:
        return False, str(exc)[:220]


def is_trivy_available() -> bool:
    return shutil.which("trivy") is not None


def get_cached_trivy_scan() -> Optional[Dict[str, Any]]:
    raw = storage.get_setting(TRIVY_CACHE_KEY, "")
    if not raw:
        return None
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def get_autofix_status() -> Dict[str, Any]:
    return dict(_autofix_state)


def _inspect_image_compose_meta(client: docker.DockerClient) -> Dict[str, Dict[str, Any]]:
    """Mapea cada imagen Docker en ejecución a sus contenedores, directorio Compose y estrategia Auto-Fix."""
    meta: Dict[str, Dict[str, Any]] = {}
    panel_name = os.environ.get("PANEL_CONTAINER_NAME", "sos_cloud_panel")
    for c in client.containers.list(filters={"status": "running"}):
        cfg = c.attrs.get("Config") or {}
        img = str(cfg.get("Image") or c.attrs.get("Image") or "").strip()
        if not img:
            continue
        labels = cfg.get("Labels") or {}
        wdir = str(labels.get("com.docker.compose.project.working_dir") or "").strip()
        svc = str(labels.get("com.docker.compose.service") or "").strip()
        cfg_files_raw = str(labels.get("com.docker.compose.project.config_files") or "").strip()
        cfg_files = [p.strip() for p in cfg_files_raw.split(",") if p.strip().startswith("/")]
        entry = meta.setdefault(img, {
            "containers": [],
            "compose_dir": "",
            "compose_files": [],
            "compose_services": [],
            "is_self_panel": False,
        })
        entry["containers"].append(c.name)
        if c.name == panel_name or "sos_cloud_panel" in c.name or "sos_server_panel" in c.name:
            entry["is_self_panel"] = True
        if wdir and not entry["compose_dir"]:
            entry["compose_dir"] = wdir
        if cfg_files and not entry["compose_files"]:
            entry["compose_files"] = cfg_files
        if svc and svc not in entry["compose_services"]:
            entry["compose_services"].append(svc)
    return meta


def _detect_autofix_strategy(image: str, info: Dict[str, Any], fixable_crit: int, fixable_high: int, total_crit: int, total_high: int) -> Tuple[str, str]:
    if info.get("is_self_panel"):
        return "self_update", "Usar botón '⬆️ Actualizar Panel' en la barra superior"
    if fixable_crit == 0 and fixable_high == 0 and (total_crit > 0 or total_high > 0):
        return "eol", "Sin parches disponibles en el OS base (imagen EOL); mitigar con CrowdSec o migrar versión"
    wdir = info.get("compose_dir") or ""
    svcs = info.get("compose_services") or []
    if not wdir or not svcs:
        return "manual", "Contenedor sin etiquetas Docker Compose; actualizar manualmente"

    # Revisar si el docker-compose.yml construye localmente (build:) o hace pull de registry
    host_compose = os.path.join("/hostfs", wdir.lstrip("/"), "docker-compose.yml")
    has_build = False
    if os.path.isfile(host_compose):
        try:
            txt = open(host_compose, "r", encoding="utf-8", errors="ignore").read()
            if re.search(r"^\s*build\s*:", txt, re.MULTILINE):
                has_build = True
        except Exception:
            pass
    # Si la imagen no tiene tag explícito con ':' ni registry '/' suele ser construida localmente
    is_local_img = (":" not in image and "/" not in image) or (has_build and "/" not in image)
    if is_local_img:
        return "rebuild", f"Reconstruir con capas base actualizadas (docker compose build --pull --no-cache)"
    return "pull", f"Descargar últimos parches oficiales de '{image}' (docker compose pull && up -d)"


def _scan_single_image_trivy(image: str, meta_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cmd = [
        "trivy", "image",
        "--format", "json",
        "--scanners", "vuln",
        "--severity", "HIGH,CRITICAL",
        "--quiet",
        "--no-progress",
        "--timeout", "300s",
        image,
    ]
    info = meta_info or {}
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=320, check=False)
        if res.returncode != 0 and not (res.stdout or "").strip().startswith("{"):
            return {
                "image": image,
                "ok": False,
                "critical": 0,
                "high": 0,
                "fixable_critical": 0,
                "fixable_high": 0,
                "top_cves": [],
                "containers": info.get("containers") or [],
                "compose_dir": info.get("compose_dir") or "",
                "compose_services": info.get("compose_services") or [],
                "autofix_strategy": "none",
                "autofix_note": "Error durante escaneo Trivy",
                "error": (res.stderr or f"exit {res.returncode}")[:220],
            }
        payload = json.loads(res.stdout or "{}")
        crit = high = fix_crit = fix_high = 0
        all_cves: List[Dict[str, Any]] = []
        seen_ids: Set[str] = set()
        for r in (payload.get("Results") or []):
            for v in (r.get("Vulnerabilities") or []):
                sev = str(v.get("Severity") or "").upper()
                fixed_v = str(v.get("FixedVersion") or "").strip()
                is_fixable = bool(fixed_v and fixed_v != "-")
                if sev == "CRITICAL":
                    crit += 1
                    if is_fixable:
                        fix_crit += 1
                elif sev == "HIGH":
                    high += 1
                    if is_fixable:
                        fix_high += 1
                vid = str(v.get("VulnerabilityID") or "")
                if vid and vid not in seen_ids:
                    seen_ids.add(vid)
                    all_cves.append({
                        "id": vid,
                        "severity": sev,
                        "pkg": str(v.get("PkgName") or ""),
                        "installed": str(v.get("InstalledVersion") or ""),
                        "fixed": fixed_v or "-",
                        "fixable": is_fixable,
                        "title": str(v.get("Title") or "")[:120],
                    })
        # Priorizar: corregibles CRITICAL -> corregibles HIGH -> sin parche CRITICAL -> sin parche HIGH
        all_cves.sort(key=lambda x: (0 if x["fixable"] else 1, 0 if x["severity"] == "CRITICAL" else 1, x["id"]))
        strategy, note = _detect_autofix_strategy(image, info, fix_crit, fix_high, crit, high)
        return {
            "image": image,
            "ok": True,
            "critical": crit,
            "high": high,
            "fixable_critical": fix_crit,
            "fixable_high": fix_high,
            "top_cves": all_cves[:25],
            "containers": info.get("containers") or [],
            "compose_dir": info.get("compose_dir") or "",
            "compose_services": info.get("compose_services") or [],
            "autofix_strategy": strategy,
            "autofix_note": note,
            "error": "",
        }
    except Exception as exc:
        return {
            "image": image,
            "ok": False,
            "critical": 0,
            "high": 0,
            "fixable_critical": 0,
            "fixable_high": 0,
            "top_cves": [],
            "containers": info.get("containers") or [],
            "compose_dir": info.get("compose_dir") or "",
            "compose_services": info.get("compose_services") or [],
            "autofix_strategy": "none",
            "autofix_note": "",
            "error": str(exc)[:220],
        }


def list_running_scan_targets() -> List[Dict[str, Any]]:
    """Lista las imágenes y contenedores en ejecución disponibles para escaneo individual."""
    client = None
    try:
        client = docker.from_env()
        meta = _inspect_image_compose_meta(client)
        return [
            {"image": img, "containers": sorted(info.get("containers") or [])}
            for img, info in sorted(meta.items())
        ]
    except Exception:
        return []
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def run_trivy_scan_single(target: str) -> Dict[str, Any]:
    """Escanea con Trivy una sola imagen o contenedor en ejecución y actualiza el reporte cacheado."""
    if not is_trivy_available():
        return {"ok": False, "message": "Binario 'trivy' no instalado en el contenedor."}

    if not _trivy_lock.acquire(blocking=False):
        return {"ok": False, "message": "Ya hay un escaneo de CVEs Trivy en curso."}

    try:
        needle = (target or "").strip()
        if not needle:
            return {"ok": False, "message": "Debe indicar un contenedor o imagen."}

        client = None
        try:
            client = docker.from_env()
            images_meta = _inspect_image_compose_meta(client)
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass

        matched_img = None
        matched_info = None
        if needle in images_meta:
            matched_img = needle
            matched_info = images_meta[needle]
        else:
            for img, info in images_meta.items():
                if needle in (info.get("containers") or []):
                    matched_img = img
                    matched_info = info
                    break

        if not matched_img:
            return {"ok": False, "message": f"Contenedor o imagen '{needle}' no encontrado en ejecución."}

        new_scan = _scan_single_image_trivy(matched_img, matched_info)
        cached = get_cached_trivy_scan() or {"ok": True, "images": []}
        prev_imgs = list(cached.get("images") or [])
        replaced = False
        updated_imgs: List[Dict[str, Any]] = []
        cset = set((matched_info or {}).get("containers") or [])
        for row in prev_imgs:
            if row.get("image") == matched_img or (cset and (cset & set(row.get("containers") or []))):
                if not replaced:
                    updated_imgs.append(new_scan)
                    replaced = True
            else:
                updated_imgs.append(row)
        if not replaced:
            updated_imgs.append(new_scan)

        updated_imgs.sort(key=lambda x: (-int(x.get("fixable_critical") or 0), -int(x.get("critical") or 0), -int(x.get("high") or 0), x.get("image", "")))
        report = {
            "ok": True,
            "scanned_at": int(time.time()),
            "images_scanned": len(updated_imgs),
            "total_critical": sum(int(x.get("critical") or 0) for x in updated_imgs),
            "total_high": sum(int(x.get("high") or 0) for x in updated_imgs),
            "total_fixable_critical": sum(int(x.get("fixable_critical") or 0) for x in updated_imgs),
            "total_fixable_high": sum(int(x.get("fixable_high") or 0) for x in updated_imgs),
            "images": updated_imgs,
        }
        storage.set_setting(TRIVY_CACHE_KEY, json.dumps(report))
        return {"ok": True, "image_scan": new_scan, "report": report}
    finally:
        _trivy_lock.release()


def run_trivy_scan() -> Dict[str, Any]:
    """Escanea vulnerabilidades HIGH/CRITICAL en todas las imágenes Docker en ejecución."""
    if not is_trivy_available():
        return {"ok": False, "message": "Binario 'trivy' no instalado en el contenedor."}

    if not _trivy_lock.acquire(blocking=False):
        return {"ok": False, "message": "Ya hay un escaneo de CVEs Trivy en curso."}

    try:
        client = None
        try:
            client = docker.from_env()
            images_meta = _inspect_image_compose_meta(client)
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass

        results: List[Dict[str, Any]] = []
        total_crit = total_high = total_fix_crit = total_fix_high = 0
        for img, info in sorted(images_meta.items()):
            r = _scan_single_image_trivy(img, info)
            total_crit += int(r.get("critical") or 0)
            total_high += int(r.get("high") or 0)
            total_fix_crit += int(r.get("fixable_critical") or 0)
            total_fix_high += int(r.get("fixable_high") or 0)
            results.append(r)

        results.sort(key=lambda x: (-int(x.get("fixable_critical") or 0), -int(x.get("critical") or 0), -int(x.get("high") or 0), x["image"]))
        report = {
            "ok": True,
            "scanned_at": int(time.time()),
            "images_scanned": len(results),
            "total_critical": total_crit,
            "total_high": total_high,
            "total_fixable_critical": total_fix_crit,
            "total_fixable_high": total_fix_high,
            "images": results,
        }
        storage.set_setting(TRIVY_CACHE_KEY, json.dumps(report))
        return report
    finally:
        _trivy_lock.release()


def _apply_overlay_hardening(image: str) -> Tuple[bool, str]:
    """Aplica una capa final no destructiva sobre la imagen local (sin modificar Dockerfile ni Git):
    - Actualiza paquetes OS (apk upgrade / apt-get upgrade).
    - En imágenes Node cuyo CMD/Entrypoint no usa npm, elimina el CLI npm/npx/corepack (elimina CVEs de tar/cross-spawn/brace-expansion).
    - Si el CMD usa npm, actualiza npm@latest.
    Preserva exactamente el USER, WORKDIR, ENV, CMD y ENTRYPOINT originales.
    """
    client = None
    try:
        client = docker.from_env()
        img_obj = client.images.get(image)
        cfg = (img_obj.attrs or {}).get("Config") or {}
        orig_user = str(cfg.get("User") or "").strip()
        cmd_tokens = " ".join((cfg.get("Entrypoint") or []) + (cfg.get("Cmd") or [])).lower()
    except Exception as exc:
        return False, f"No se pudo inspeccionar '{image}': {exc}"
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass

    uses_npm_runtime = any(tok in cmd_tokens for tok in ("npm ", "npx ", "/npm", "/npx"))
    if uses_npm_runtime:
        node_step = "if command -v npm >/dev/null 2>&1; then npm install -g npm@latest >/dev/null 2>&1 && npm cache clean --force >/dev/null 2>&1 || true; fi"
    else:
        node_step = "if [ -d /usr/local/lib/node_modules/npm ]; then rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx /usr/local/lib/node_modules/corepack /usr/local/bin/corepack 2>/dev/null || true; fi"

    os_step = (
        "if command -v apk >/dev/null 2>&1; then apk upgrade --no-cache >/dev/null 2>&1 || true; "
        "elif command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 && "
        "DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -qq --no-install-recommends >/dev/null 2>&1 && "
        "rm -rf /var/lib/apt/lists/* || true; fi"
    )

    df_lines = [f"FROM {image}"]
    if orig_user and orig_user not in ("root", "0", "0:0"):
        df_lines.append("USER root")
    df_lines.append(f"RUN {os_step} && {node_step}")
    if orig_user and orig_user not in ("root", "0", "0:0"):
        df_lines.append(f"USER {orig_user}")
    dockerfile_content = "\n".join(df_lines) + "\n"

    try:
        res = subprocess.run(
            ["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "--", "docker", "build", "-q", "-t", image, "-"],
            input=dockerfile_content,
            text=True,
            capture_output=True,
            timeout=240,
            check=False,
        )
        if res.returncode == 0:
            action_desc = "OS upgrade + npm@latest" if uses_npm_runtime else "OS upgrade + limpieza CLI npm/npx"
            return True, action_desc
        return False, ((res.stderr or "") + (res.stdout or "")).strip()[-180:]
    except Exception as exc:
        return False, str(exc)[:180]


def run_image_autofix(image: str) -> Dict[str, Any]:
    """Ejecuta Auto-Fix (pull o build --pull --no-cache) sobre una imagen Docker y la re-escanea con Trivy."""
    if not _autofix_lock.acquire(blocking=False):
        return {"ok": False, "message": "Ya hay un Auto-Fix de imagen en ejecución."}

    _autofix_state.update({
        "running": True,
        "image": image,
        "strategy": "",
        "started_at": int(time.time()),
        "finished_at": 0,
        "last_ok": None,
        "last_message": f"Preparando Auto-Fix para {image}...",
    })
    try:
        client = None
        try:
            client = docker.from_env()
            images_meta = _inspect_image_compose_meta(client)
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass

        cached = get_cached_trivy_scan() or {}
        prev_row = next((x for x in (cached.get("images") or []) if x.get("image") == image), {})
        info = images_meta.get(image)
        actual_image = image
        if not info and prev_row.get("containers"):
            # Fallback: Docker Compose v2 cambia '_' por '-' al reconstruir imágenes locales
            prev_cset = set(prev_row.get("containers") or [])
            for img_k, meta_v in images_meta.items():
                if prev_cset & set(meta_v.get("containers") or []):
                    info = meta_v
                    actual_image = img_k
                    break
        if not info:
            raise RuntimeError(f"Imagen '{image}' no encontrada en contenedores en ejecución. Pulse 'Escanear CVEs (Trivy)' para refrescar la lista.")
        if info.get("is_self_panel"):
            raise RuntimeError("Para actualizar el propio panel use el botón '⬆️ Actualizar Panel'.")

        wdir = info.get("compose_dir") or ""
        services = [s for s in (info.get("compose_services") or []) if SAFE_SERVICE_RE.match(s)]
        if not wdir or not wdir.startswith("/") or not services:
            raise RuntimeError(f"No se encontró proyecto Docker Compose válido para '{actual_image}'.")

        strategy = prev_row.get("autofix_strategy") or _detect_autofix_strategy(actual_image, info, 1, 1, 1, 1)[0]
        if strategy not in ("pull", "rebuild"):
            raise RuntimeError(prev_row.get("autofix_note") or f"La imagen '{actual_image}' no admite Auto-Fix automático ({strategy}).")

        _autofix_state["strategy"] = strategy
        _autofix_state["last_message"] = f"Ejecutando {strategy} en {wdir} ({', '.join(services)})..."

        compose_base = ["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "--", "docker", "compose", "--project-directory", wdir]
        for cf in (info.get("compose_files") or []):
            if cf.startswith("/") and os.path.isfile("/hostfs" + cf):
                compose_base += ["-f", cf]

        if strategy == "pull":
            cmd1 = compose_base + ["pull"] + services
        else:
            cmd1 = compose_base + ["build", "--pull", "--no-cache"] + services

        r1 = subprocess.run(cmd1, capture_output=True, text=True, timeout=600, check=False)
        if r1.returncode != 0:
            raise RuntimeError(f"Error en docker compose {strategy}: {((r1.stderr or '') + (r1.stdout or '')).strip()[-280:]}")

        hardening_note = ""
        if strategy == "rebuild":
            _autofix_state["last_message"] = f"Aplicando capa de hardening (OS + limpieza npm/npx) sobre '{actual_image}'..."
            # Detectar nombre de imagen recién construida (Compose v2 puede usar '-' en vez de '_')
            candidate_imgs = [actual_image]
            if "_" in actual_image:
                candidate_imgs.insert(0, actual_image.replace("_", "-"))
            for cand in candidate_imgs:
                ok_ov, ov_msg = _apply_overlay_hardening(cand)
                if ok_ov:
                    hardening_note = f" + hardening ({ov_msg})"
                    break

        cmd2 = compose_base + ["up", "-d", "--no-build"] + services if strategy == "rebuild" else compose_base + ["up", "-d"] + services
        r2 = subprocess.run(cmd2, capture_output=True, text=True, timeout=180, check=False)
        if r2.returncode != 0:
            raise RuntimeError(f"Error recreando contenedor: {((r2.stderr or '') + (r2.stdout or '')).strip()[-280:]}")

        # Re-inspeccionar por si Docker Compose v2 renombró la imagen ('_' -> '-')
        post_image = actual_image
        post_info = info
        try:
            c2 = docker.from_env()
            post_meta = _inspect_image_compose_meta(c2)
            c2.close()
            orig_cset = set(info.get("containers") or [])
            for img_k, meta_v in post_meta.items():
                if orig_cset & set(meta_v.get("containers") or []):
                    post_image = img_k
                    post_info = meta_v
                    break
        except Exception:
            pass

        # Re-escanear solo esta imagen actualizada para refrescar el tablero al instante
        _autofix_state["last_message"] = f"Contenedor actualizado. Re-escaneando '{post_image}' con Trivy..."
        new_scan = _scan_single_image_trivy(post_image, post_info)
        if cached and isinstance(cached.get("images"), list):
            updated_imgs = [new_scan if x.get("image") in (image, post_image) else x for x in cached["images"]]
            cached["images"] = updated_imgs
            cached["total_critical"] = sum(int(x.get("critical") or 0) for x in updated_imgs)
            cached["total_high"] = sum(int(x.get("high") or 0) for x in updated_imgs)
            cached["total_fixable_critical"] = sum(int(x.get("fixable_critical") or 0) for x in updated_imgs)
            cached["total_fixable_high"] = sum(int(x.get("fixable_high") or 0) for x in updated_imgs)
            cached["scanned_at"] = int(time.time())
            storage.set_setting(TRIVY_CACHE_KEY, json.dumps(cached))

        msg = (
            f"Auto-Fix ({strategy}{hardening_note}) completado en '{post_image}'. "
            f"Ahora: {new_scan.get('fixable_critical', 0)} Crít. corregibles / {new_scan.get('fixable_high', 0)} Altas corregibles."
        )
        _autofix_state.update({"running": False, "finished_at": int(time.time()), "last_ok": True, "last_message": msg})
        return {"ok": True, "message": msg, "image_scan": new_scan}
    except Exception as exc:
        err_msg = str(exc)[:300]
        _autofix_state.update({"running": False, "finished_at": int(time.time()), "last_ok": False, "last_message": err_msg})
        return {"ok": False, "message": err_msg}
    finally:
        _autofix_lock.release()
