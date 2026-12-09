"""Integración CrowdSec (Motor Comportamental + CTI Colaborativa Anti-Agentes IA).

Soporta autodetección transparente:
1. Contenedor Docker CrowdSec (ej. sos_crowdsec vía docker-compose --profile crowdsec).
2. Instalación nativa en el servidor host (vía nsenter -> cscli).
"""
import ipaddress
import json
import logging
import os
import re
import subprocess
from typing import Any, Dict, List, Optional, Set, Tuple

import docker

_logger = logging.getLogger("sos_crowdsec")
DURATION_RE = re.compile(r"^\d{1,4}[smhd]$")


def _find_crowdsec_container() -> Optional[str]:
    preferred = (os.environ.get("CROWDSEC_CONTAINER_NAME") or "sos_crowdsec").strip()
    client = None
    try:
        client = docker.from_env()
        for c in client.containers.list(filters={"status": "running"}):
            if c.name == preferred:
                return c.name
            img = str((c.attrs.get("Config") or {}).get("Image") or c.attrs.get("Image") or "").lower()
            if "crowdsec" in img and "bouncer" not in img:
                return c.name
    except Exception:
        pass
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
    return None


def _run_cscli(args: List[str], timeout: int = 12) -> Tuple[bool, str, str]:
    """Ejecuta `cscli <args>` en el contenedor CrowdSec o en el host. Retorna (ok, mode, stdout_or_err)."""
    cname = _find_crowdsec_container()
    if cname:
        client = None
        try:
            client = docker.from_env()
            exec_id = client.api.exec_create(cname, ["cscli"] + args, stdout=True, stderr=True)["Id"]
            out_chunks: List[str] = []
            err_chunks: List[str] = []
            for out_b, err_b in client.api.exec_start(exec_id, stream=True, demux=True):
                if out_b:
                    out_chunks.append(out_b.decode("utf-8", errors="replace"))
                if err_b:
                    err_chunks.append(err_b.decode("utf-8", errors="replace"))
            code = client.api.exec_inspect(exec_id).get("ExitCode")
            if code == 0:
                return True, f"docker:{cname}", "".join(out_chunks)
            return False, f"docker:{cname}", ("".join(err_chunks) or "".join(out_chunks)).strip()[:300]
        except Exception as exc:
            return False, f"docker:{cname}", str(exc)[:300]
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass

    # Fallback: CrowdSec instalado nativamente en el host
    cmd = ["nsenter", "-t", "1", "-m", "-n", "--", "cscli"] + args
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        if res.returncode == 0:
            return True, "host", res.stdout or ""
        return False, "none", ((res.stderr or "") + (res.stdout or "")).strip()[:300]
    except Exception as exc:
        return False, "none", str(exc)[:300]


def _parse_json_safe(raw: str, default: Any) -> Any:
    txt = (raw or "").strip()
    if not txt or txt == "null":
        return default
    try:
        return json.loads(txt)
    except Exception:
        return default


def get_crowdsec_overview() -> Dict[str, Any]:
    """Retorna estado, decisiones activas, alertas recientes y colecciones de CrowdSec."""
    ok_ver, mode, ver_out = _run_cscli(["version"])
    if not ok_ver:
        return {
            "ok": True,
            "installed": False,
            "mode": "none",
            "version": "",
            "decisions": [],
            "alerts": [],
            "bouncers": [],
            "collections_count": 0,
            "detail": "CrowdSec no detectado. Actívelo con: docker compose --profile crowdsec up -d",
        }

    ver_line = ""
    for ln in ver_out.splitlines():
        if "version:" in ln.lower():
            ver_line = ln.split(":", 1)[1].strip()
            break
    if not ver_line and ver_out.strip():
        ver_line = ver_out.strip().splitlines()[0][:60]

    ok_dec, _, dec_raw = _run_cscli(["decisions", "list", "-a", "-o", "json"])
    raw_alerts_dec = _parse_json_safe(dec_raw, []) if ok_dec else []
    decisions: List[Dict[str, Any]] = []
    if isinstance(raw_alerts_dec, list):
        for alert in raw_alerts_dec:
            for d in (alert.get("decisions") or []):
                decisions.append({
                    "id": d.get("id"),
                    "ip": str(d.get("value") or ""),
                    "scope": str(d.get("scope") or "Ip"),
                    "origin": str(d.get("origin") or "crowdsec"),
                    "type": str(d.get("type") or "ban"),
                    "scenario": str(d.get("scenario") or alert.get("scenario") or ""),
                    "duration": str(d.get("duration") or ""),
                })
                if len(decisions) >= 150:
                    break
            if len(decisions) >= 150:
                break

    ok_al, _, al_raw = _run_cscli(["alerts", "list", "-l", "30", "-o", "json"])
    raw_alerts = _parse_json_safe(al_raw, []) if ok_al else []
    alerts: List[Dict[str, Any]] = []
    if isinstance(raw_alerts, list):
        for a in raw_alerts:
            src = a.get("source") or {}
            alerts.append({
                "id": a.get("id"),
                "created_at": str(a.get("created_at") or ""),
                "ip": str(src.get("ip") or src.get("value") or "-"),
                "country": str(src.get("cn") or ""),
                "scenario": str(a.get("scenario") or ""),
                "events_count": int(a.get("events_count") or 0),
                "message": str(a.get("message") or "")[:140],
            })

    ok_b, _, b_raw = _run_cscli(["bouncers", "list", "-o", "json"])
    bouncers_raw = _parse_json_safe(b_raw, []) if ok_b else []
    bouncers = [str(b.get("name") or "") for b in bouncers_raw if isinstance(b, dict) and b.get("name")] if isinstance(bouncers_raw, list) else []

    ok_c, _, c_raw = _run_cscli(["collections", "list", "-o", "json"])
    col_data = _parse_json_safe(c_raw, {}) if ok_c else {}
    collections_count = len(col_data.get("collections") or []) if isinstance(col_data, dict) else 0

    return {
        "ok": True,
        "installed": True,
        "mode": mode,
        "version": ver_line,
        "decisions_count": len(decisions),
        "decisions": decisions,
        "alerts": alerts,
        "bouncers": bouncers,
        "collections_count": collections_count,
        "detail": f"Activo ({mode}) • {collections_count} colecciones",
    }


def get_local_ban_ips(limit: int = 200) -> Set[str]:
    """Obtiene IPs baneadas localmente por CrowdSec (para sincronizar en SOS_GUARD si no hay bouncer externo)."""
    ok_dec, _, dec_raw = _run_cscli(["decisions", "list", "-o", "json"])
    if not ok_dec:
        return set()
    data = _parse_json_safe(dec_raw, [])
    ips: Set[str] = set()
    if isinstance(data, list):
        for alert in data:
            for d in (alert.get("decisions") or []):
                val = str(d.get("value") or "").strip()
                if not val or "/" in val:
                    continue
                try:
                    ips.add(str(ipaddress.ip_address(val)))
                except ValueError:
                    continue
                if len(ips) >= limit:
                    return ips
    return ips


def add_decision(raw_ip: str, duration: str = "4h", reason: str = "Bloqueo manual desde Panel") -> Tuple[bool, str]:
    try:
        ip_norm = str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError:
        return False, "Dirección IP inválida."

    dur = (duration or "4h").strip().lower()
    if not DURATION_RE.match(dur):
        dur = "4h"
    safe_reason = (reason or "manual").strip()[:120]

    ok, _mode, out = _run_cscli(["decisions", "add", "--ip", ip_norm, "--duration", dur, "--reason", safe_reason])
    if ok:
        return True, f"IP {ip_norm} baneada en CrowdSec por {dur}."
    return False, out or "No se pudo registrar la decisión en CrowdSec."


def remove_decision(raw_ip: str) -> Tuple[bool, str]:
    target = raw_ip.strip()
    try:
        if "/" in target:
            target = str(ipaddress.ip_network(target, strict=False))
            flag = "--range"
        else:
            target = str(ipaddress.ip_address(target))
            flag = "--ip"
    except ValueError:
        return False, "IP o rango CIDR inválido."

    ok, _mode, out = _run_cscli(["decisions", "delete", flag, target])
    if ok:
        return True, f"Decisión eliminada en CrowdSec para {target}."
    return False, out or "No se pudo eliminar la decisión en CrowdSec."
