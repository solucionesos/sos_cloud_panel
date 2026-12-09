"""Motor de Postura del Host Anti-Agentes IA:
- Vigía de puertos expuestos (0.0.0.0 / :: vs 127.0.0.1) con detección de puertos riesgosos.
- Auditoría de hardening de OpenSSH (/etc/ssh/sshd_config + sshd_config.d).
- Escáner de vulnerabilidades (CVEs) en imágenes Docker activas mediante Trivy (Apache-2.0).
"""
import glob
import json
import logging
import os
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
TRIVY_CACHE_KEY = "hardening_trivy_last_scan"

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


def scan_exposed_ports() -> Dict[str, Any]:
    """Enumera puertos TCP/UDP en escucha y clasifica exposición pública vs local."""
    items: List[Dict[str, Any]] = []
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
    # En OpenSSH, la primera coincidencia gana; los Include suelen ir al inicio en Ubuntu 22/24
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


def audit_ssh_config() -> Dict[str, Any]:
    """Audita el endurecimiento de OpenSSH en el servidor host (0–100)."""
    directives, files = _parse_sshd_directives()
    if not files:
        return {"ok": False, "score": 0, "checks": [], "files": [], "error": "No se encontró /etc/ssh/sshd_config"}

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

    # 1. PermitRootLogin (25 pts)
    prl = directives.get("permitrootlogin", "prohibit-password (default)").lower()
    if prl == "no":
        add_check("PermitRootLogin", "Acceso SSH directo como root deshabilitado", "pass", 25, 25, prl, "Óptimo.")
    elif prl in ("prohibit-password", "without-password", "prohibit-password (default)"):
        add_check("PermitRootLogin", "Acceso root solo con llave (recomendable deshabilitar)", "warn", 15, 25, prl, "Configure 'PermitRootLogin no'.")
    else:
        add_check("PermitRootLogin", "Acceso SSH root con contraseña habilitado", "fail", 0, 25, prl, "CRÍTICO: Configure 'PermitRootLogin no'.")

    # 2. PasswordAuthentication (25 pts)
    pa = directives.get("passwordauthentication", "yes (default)").lower()
    if pa == "no":
        add_check("PasswordAuthentication", "Autenticación SSH por contraseña deshabilitada", "pass", 25, 25, pa, "Óptimo (solo llaves SSH).")
    else:
        add_check("PasswordAuthentication", "Autenticación SSH por contraseña activa", "fail", 0, 25, pa, "Deshabilite contraseñas ('PasswordAuthentication no') y use llaves Ed25519.")

    # 3. PermitEmptyPasswords (15 pts)
    pep = directives.get("permitemptypasswords", "no (default)").lower()
    if pep.startswith("no"):
        add_check("PermitEmptyPasswords", "Contraseñas vacías bloqueadas", "pass", 15, 15, pep, "Óptimo.")
    else:
        add_check("PermitEmptyPasswords", "Contraseñas vacías permitidas", "fail", 0, 15, pep, "CRÍTICO: Configure 'PermitEmptyPasswords no'.")

    # 4. MaxAuthTries (15 pts)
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

    # 5. X11Forwarding (10 pts)
    x11 = directives.get("x11forwarding", "no (default)").lower()
    if x11.startswith("no"):
        add_check("X11Forwarding", "X11Forwarding deshabilitado", "pass", 10, 10, x11, "Óptimo.")
    else:
        add_check("X11Forwarding", "X11Forwarding habilitado innecesariamente", "warn", 0, 10, x11, "Configure 'X11Forwarding no'.")

    # 6. PubkeyAuthentication (10 pts)
    pka = directives.get("pubkeyauthentication", "yes (default)").lower()
    if pka.startswith("yes"):
        add_check("PubkeyAuthentication", "Autenticación por llave pública habilitada", "pass", 10, 10, pka, "Óptimo.")
    else:
        add_check("PubkeyAuthentication", "Autenticación por llave pública deshabilitada", "fail", 0, 10, pka, "Habilite 'PubkeyAuthentication yes'.")

    return {
        "ok": True,
        "score": min(100, score),
        "files": files,
        "checks": checks,
    }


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


def _scan_single_image_trivy(image: str) -> Dict[str, Any]:
    cmd = [
        "trivy", "image",
        "--format", "json",
        "--severity", "HIGH,CRITICAL",
        "--quiet",
        "--no-progress",
        "--timeout", "120s",
        image,
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=135, check=False)
        if res.returncode != 0 and not (res.stdout or "").strip().startswith("{"):
            return {
                "image": image,
                "ok": False,
                "critical": 0,
                "high": 0,
                "top_cves": [],
                "error": (res.stderr or f"exit {res.returncode}")[:200],
            }
        payload = json.loads(res.stdout or "{}")
        crit = 0
        high = 0
        top_cves: List[Dict[str, str]] = []
        seen_ids: Set[str] = set()
        for r in (payload.get("Results") or []):
            for v in (r.get("Vulnerabilities") or []):
                sev = str(v.get("Severity") or "").upper()
                if sev == "CRITICAL":
                    crit += 1
                elif sev == "HIGH":
                    high += 1
                vid = str(v.get("VulnerabilityID") or "")
                if vid and vid not in seen_ids and len(top_cves) < 12:
                    seen_ids.add(vid)
                    top_cves.append({
                        "id": vid,
                        "severity": sev,
                        "pkg": str(v.get("PkgName") or ""),
                        "installed": str(v.get("InstalledVersion") or ""),
                        "fixed": str(v.get("FixedVersion") or "-"),
                        "title": str(v.get("Title") or "")[:110],
                    })
        top_cves.sort(key=lambda x: 0 if x["severity"] == "CRITICAL" else 1)
        return {
            "image": image,
            "ok": True,
            "critical": crit,
            "high": high,
            "top_cves": top_cves,
            "error": "",
        }
    except Exception as exc:
        return {"image": image, "ok": False, "critical": 0, "high": 0, "top_cves": [], "error": str(exc)[:200]}


def run_trivy_scan() -> Dict[str, Any]:
    """Escanea vulnerabilidades HIGH/CRITICAL en todas las imágenes Docker en ejecución."""
    if not is_trivy_available():
        return {"ok": False, "message": "Binario 'trivy' no instalado en el contenedor."}

    if not _trivy_lock.acquire(blocking=False):
        return {"ok": False, "message": "Ya hay un escaneo de CVEs Trivy en curso."}

    try:
        images_map: Dict[str, List[str]] = {}
        client = None
        try:
            client = docker.from_env()
            for c in client.containers.list(filters={"status": "running"}):
                img = str((c.attrs.get("Config") or {}).get("Image") or c.attrs.get("Image") or "").strip()
                if img:
                    images_map.setdefault(img, []).append(c.name)
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass

        results: List[Dict[str, Any]] = []
        total_crit = 0
        total_high = 0
        for img, cnames in sorted(images_map.items()):
            r = _scan_single_image_trivy(img)
            r["containers"] = cnames
            total_crit += int(r.get("critical") or 0)
            total_high += int(r.get("high") or 0)
            results.append(r)

        results.sort(key=lambda x: (-int(x.get("critical") or 0), -int(x.get("high") or 0), x["image"]))
        report = {
            "ok": True,
            "scanned_at": int(time.time()),
            "images_scanned": len(results),
            "total_critical": total_crit,
            "total_high": total_high,
            "images": results,
        }
        storage.set_setting(TRIVY_CACHE_KEY, json.dumps(report))
        return report
    finally:
        _trivy_lock.release()
