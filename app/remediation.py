"""Motor de Auto-Remediación ('Fix' en 1 Clic) para Incidentes y Controles de Salud, SSL, Nginx, Odoo y Disco."""
import glob
import json
import logging
import os
import re
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple

import dns.resolver
import docker

import discovery
import health_monitor
import notifications
import security_scanner
import storage

_logger = logging.getLogger("sos_remediation")

HOST_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/root",
    "DEBIAN_FRONTEND": "noninteractive",
}

WILDCARD_STATE_DIR = "/tmp/sos_certbot_wildcard"


def _host_run(cmd: List[str], timeout: int = 90, input_bytes: Optional[bytes] = None) -> Tuple[int, str, str]:
    full_cmd = ["nsenter", "-t", "1", "-m", "-u", "-n", "-i", "--"] + cmd
    try:
        res = subprocess.run(
            full_cmd,
            input=input_bytes,
            capture_output=True,
            timeout=timeout,
            env=HOST_ENV,
            check=False,
        )
        out = (res.stdout or b"").decode("utf-8", errors="replace").strip()
        err = (res.stderr or b"").decode("utf-8", errors="replace").strip()
        return res.returncode, out, err
    except subprocess.TimeoutExpired:
        return 124, "", f"Tiempo de espera agotado ({timeout}s)"
    except Exception as exc:
        return 1, "", str(exc)


# --- Diagnóstico Inteligente de Opciones de Remediación ---

def _iter_host_nginx_files() -> List[Tuple[str, str]]:
    """Devuelve pares (host_path, container_path) únicos de archivos Nginx activos en el host."""
    seen = set()
    out: List[Tuple[str, str]] = []
    for sdir in (discovery.NGINX_SITES_PATH, "/hostfs/etc/nginx/sites-enabled", "/hostfs/etc/nginx/conf.d"):
        if not sdir or not os.path.isdir(sdir):
            continue
        for entry in sorted(os.listdir(sdir)):
            fp = os.path.join(sdir, entry)
            if os.path.islink(fp):
                link_dest = os.readlink(fp)
                host_path = link_dest if link_dest.startswith("/") else os.path.normpath(os.path.join("/etc/nginx/sites-enabled", link_dest))
            elif fp.startswith("/hostfs/"):
                host_path = fp[len("/hostfs"):]
            else:
                host_path = fp
            container_path = os.path.join("/hostfs", host_path.lstrip("/")) if not host_path.startswith("/hostfs/") else host_path
            if host_path in seen or not os.path.isfile(container_path):
                continue
            seen.add(host_path)
            out.append((host_path, container_path))
    return out


def _inspect_nginx_ssl_context(domain: str) -> Dict[str, Any]:
    """Inspecciona en Nginx si 'domain' tiene bloque propio o está cubierto por un bloque wildcard (*.base)."""
    dom = (domain or "").strip().lower()
    parts = dom.split(".")
    wildcard_cand = "*." + ".".join(parts[1:]) if len(parts) >= 3 else ""

    has_dedicated_block = False
    dedicated_cert_names: List[str] = []
    matching_wildcard_blocks: List[Dict[str, str]] = []
    all_nginx_cert_names = set()

    for host_path, container_path in _iter_host_nginx_files():
        try:
            with open(container_path, "r", encoding="utf-8", errors="ignore") as f:
                raw_txt = f.read()
        except Exception:
            continue
        clean_txt = "\n".join(ln for ln in raw_txt.splitlines() if not ln.lstrip().startswith("#"))
        for m_all in re.findall(r"ssl_certificate\s+/etc/letsencrypt/live/([^/\s;]+)/", clean_txt):
            all_nginx_cert_names.add(m_all.strip())

        for hdr, body in discovery._extract_nginx_blocks(clean_txt, "server"):
            if hdr:
                continue
            snames: List[str] = []
            for sn in re.findall(r"server_name\s+([^;]+);", body):
                for item in sn.split():
                    item_l = item.strip().lower()
                    if item_l and item_l != "_":
                        snames.append(item_l)
            certs_in_block = re.findall(r"ssl_certificate\s+/etc/letsencrypt/live/([^/\s;]+)/", body)
            if dom in snames:
                has_dedicated_block = True
                for cn in certs_in_block:
                    if cn not in dedicated_cert_names:
                        dedicated_cert_names.append(cn)
            if wildcard_cand and wildcard_cand in snames:
                matching_wildcard_blocks.append({
                    "filepath": host_path,
                    "wildcard": wildcard_cand,
                    "cert_name": certs_in_block[0] if certs_in_block else "",
                })

    return {
        "has_dedicated_block": has_dedicated_block,
        "served_by_wildcard_block": (not has_dedicated_block) and bool(matching_wildcard_blocks),
        "dedicated_cert_names": dedicated_cert_names,
        "matching_wildcard_blocks": matching_wildcard_blocks,
        "all_nginx_cert_names": all_nginx_cert_names,
    }


def _find_certbot_renewal_info(domain: str) -> Dict[str, Any]:
    """Busca en /hostfs/etc/letsencrypt/renewal/*.conf qué certificado cubre este dominio y su método."""
    dom_l = (domain or "").strip().lower()
    parts = dom_l.split(".")
    base_dom = ".".join(parts[1:]) if len(parts) >= 3 else ""
    wildcard_cand = f"*.{base_dom}" if base_dom else ""

    ssl_ctx = _inspect_nginx_ssl_context(dom_l)
    nginx_certs = ssl_ctx["all_nginx_cert_names"]
    dedicated_certs = ssl_ctx["dedicated_cert_names"]

    exact_matches: List[Dict[str, Any]] = []
    wildcard_matches: List[Dict[str, Any]] = []

    for conf_path in sorted(glob.glob("/hostfs/etc/letsencrypt/renewal/*.conf")):
        cert_name = os.path.basename(conf_path)[:-5]
        try:
            if os.path.getsize(conf_path) == 0:
                continue
            with open(conf_path, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
        except Exception:
            continue
        if not txt.strip():
            continue
        auth_m = re.search(r"^\s*authenticator\s*=\s*(\S+)", txt, re.MULTILINE)
        authenticator = auth_m.group(1).strip() if auth_m else "unknown"
        cn_l = cert_name.lower()

        if cn_l == dom_l or cn_l.startswith(dom_l + "-"):
            exact_matches.append({
                "cert_name": cert_name,
                "authenticator": authenticator,
                "is_wildcard": False,
                "in_nginx": cert_name in nginx_certs,
                "in_dedicated": cert_name in dedicated_certs,
            })
        elif base_dom and (cn_l == base_dom or cn_l.startswith(base_dom + "-")):
            wildcard_matches.append({
                "cert_name": cert_name,
                "authenticator": authenticator,
                "base_domain": base_dom,
                "wildcard_domain": wildcard_cand,
                "is_wildcard": True,
                "in_nginx": cert_name in nginx_certs,
                "in_dedicated": cert_name in dedicated_certs,
            })

    # Preferir el certificado que Nginx está referenciando realmente en el bloque de este dominio
    chosen = None
    for cand in wildcard_matches:
        if cand["in_dedicated"]:
            chosen = cand
            break
    if not chosen:
        for cand in exact_matches:
            if cand["in_dedicated"]:
                chosen = cand
                break
    if not chosen and ssl_ctx["served_by_wildcard_block"] and wildcard_matches:
        wildcard_matches.sort(key=lambda x: (not x["in_nginx"], x["cert_name"]))
        chosen = wildcard_matches[0]
    if not chosen and exact_matches:
        exact_matches.sort(key=lambda x: (not x["in_nginx"], x["cert_name"]))
        chosen = exact_matches[0]
    if not chosen and wildcard_matches:
        wildcard_matches.sort(key=lambda x: (not x["in_nginx"], x["cert_name"]))
        chosen = wildcard_matches[0]

    result = dict(chosen) if chosen else {"cert_name": "", "authenticator": "none", "is_wildcard": False}
    result["has_dedicated_block"] = ssl_ctx["has_dedicated_block"]
    result["served_by_wildcard_block"] = ssl_ctx["served_by_wildcard_block"]
    result["matching_wildcard_blocks"] = ssl_ctx["matching_wildcard_blocks"]
    return result


def _find_related_containers_for_domain(domain: str) -> List[Dict[str, Any]]:
    """Encuentra contenedores (incluso detenidos) relacionados con un dominio por puerto Nginx o por nombre."""
    nginx_map = discovery.parse_nginx_domain_mapping()
    matched_ports = [p for p, doms in (nginx_map.get("port_to_domains") or {}).items() if domain in [d.lower() for d in doms]]
    sub = domain.split(".")[0].lower()

    out = []
    seen = set()
    try:
        client = docker.from_env()
        all_c = client.containers.list(all=True)
        # Primero por puerto activo o configuración HostConfig.PortBindings
        for c in all_c:
            if c.name == os.environ.get("PANEL_CONTAINER_NAME", "sos_cloud_panel"):
                continue
            pbindings = (c.attrs.get("HostConfig", {}).get("PortBindings") or {})
            bound_ports = []
            for _, binds in pbindings.items():
                for b in (binds or []):
                    hp = b.get("HostPort", "")
                    if str(hp).isdigit():
                        bound_ports.append(int(hp))
            name_l = c.name.lower()
            if any(p in bound_ports for p in matched_ports) or (len(sub) >= 3 and sub in name_l):
                if c.name not in seen:
                    seen.add(c.name)
                    out.append({"name": c.name, "status": c.status, "is_running": c.status == "running"})
    except Exception:
        pass
    return out


def _get_nginx_sibling_domains(domain: str, nginx_map: Optional[Dict[str, Any]] = None) -> List[str]:
    """Devuelve todos los dominios que comparten bloque/sitio Nginx con 'domain' (ordenados: raíz primero)."""
    dom = (domain or "").strip().lower()
    if not dom:
        return []
    nmap = nginx_map if nginx_map is not None else discovery.parse_nginx_domain_mapping()
    groups = nmap.get("domain_groups") or {}
    siblings = list(groups.get(dom) or [])
    if dom not in siblings:
        siblings.insert(0, dom)
    return sorted(list(dict.fromkeys(siblings)), key=lambda x: (x.startswith("www."), len(x), x))


def diagnose_remediation(kind: str, target: str, control: str = "") -> Dict[str, Any]:
    """Devuelve las acciones 'Fix' ejecutables disponibles para un incidente o control específico."""
    actions: List[Dict[str, Any]] = []
    domain = target.strip().lower()
    nginx_map = discovery.parse_nginx_domain_mapping()
    explicit_nginx_domains = [d.lower() for d in (nginx_map.get("all_domains") or [])]

    # 1. Certificados SSL (incidente ssl_expiring / ssl_invalid o control SOS-TLS-01)
    if kind in ("ssl_expiring", "ssl_invalid") or control == "SOS-TLS-01":
        resolves = health_monitor._resolves_in_dns(domain)
        cert_info = _find_certbot_renewal_info(domain)

        if not resolves:
            actions.append({
                "action_id": "ignore_domain",
                "label": f"🔕 Excluir dominio sin DNS ({domain})",
                "style": "secondary",
                "description": f"El dominio '{domain}' ya no existe en DNS (NXDOMAIN). Excluirlo cerrará esta alerta y limpiará las métricas.",
                "params": {"domain": domain},
            })
        else:
            served_by_wc = bool(cert_info.get("served_by_wildcard_block"))
            uses_wc_cert = bool(cert_info.get("is_wildcard"))
            siblings = _get_nginx_sibling_domains(domain, nginx_map)
            resolvable_siblings = [d for d in siblings if health_monitor._resolves_in_dns(d)]
            has_multi_domain_group = (not served_by_wc) and len(resolvable_siblings) > 1

            if uses_wc_cert and cert_info.get("authenticator") == "manual":
                base_dom = cert_info["base_domain"]
                wc_cert_name = cert_info.get("cert_name") or base_dom
                actions.append({
                    "action_id": "ssl_wildcard_wizard",
                    "label": f"🌐 Renovar Wildcard *.{base_dom} ({wc_cert_name}) — Recomendado",
                    "style": "primary",
                    "description": (
                        f"Este dominio está cubierto por el certificado wildcard '*.{base_dom}' ({wc_cert_name}). "
                        f"Renovar el wildcard actualiza todos los subdominios de una sola vez sin riesgo de dañar otros sitios en Nginx."
                    ),
                    "params": {"base_domain": base_dom, "cert_name": wc_cert_name, "domain": domain},
                })

            if has_multi_domain_group:
                primary_dom = resolvable_siblings[0]
                joined_doms = " + ".join(resolvable_siblings)
                actions.append({
                    "action_id": "ssl_unify_san",
                    "label": f"🔗 Unificar SSL Multi-Dominio (SAN) para {joined_doms}",
                    "style": "secondary" if actions else "primary",
                    "description": (
                        f"Detectamos que {', '.join(resolvable_siblings)} comparten el mismo sitio/bloque en Nginx. "
                        f"Emitir un SSL individual para uno sobrescribe e invalida el otro. "
                        f"Esta acción emite un único certificado SAN auto-renovable (--cert-name {primary_dom} --expand) "
                        f"que cubre todos a la vez, actualiza Nginx y revalida ambos dominios."
                    ),
                    "params": {"domain": primary_dom, "domains": resolvable_siblings},
                })

            if cert_info.get("cert_name") and cert_info.get("authenticator") not in ("manual", "none"):
                actions.append({
                    "action_id": "ssl_renew_cert",
                    "label": f"🔄 Renovar Certificado '{cert_info['cert_name']}' Ahora (1-Clic)",
                    "style": "secondary" if actions else "primary",
                    "description": f"Ejecuta 'certbot renew --cert-name {cert_info['cert_name']} --force-renewal' y recarga Nginx sin cortes.",
                    "params": {"cert_name": cert_info["cert_name"], "domain": domain},
                })

            # Solo ofrecer SSL individual si tiene su propio bloque server_name (NUNCA sobre un bloque wildcard *.dominio)
            if domain in explicit_nginx_domains and cert_info.get("has_dedicated_block") and not served_by_wc and not has_multi_domain_group:
                actions.append({
                    "action_id": "ssl_issue_http01",
                    "label": (
                        f"⚡ Migrar '{domain}' a SSL Individual Auto-Renovable (protegiendo wildcard)"
                        if uses_wc_cert
                        else f"⚡ Emitir SSL Individual Auto-Renovable para {domain}"
                    ),
                    "style": "secondary" if actions else "primary",
                    "description": (
                        f"'{domain}' tiene su propio bloque server_name en Nginx. Certbot instalará un certificado HTTP-01 solo en su bloque y el panel verificará que ningún bloque wildcard (*.dominio) sea alterado."
                    ),
                    "params": {"domain": domain},
                })

    # 2. Servicio Caído (uptime_down)
    elif kind == "uptime_down":
        resolves = health_monitor._resolves_in_dns(domain)
        rel_containers = _find_related_containers_for_domain(domain)
        for rc in rel_containers:
            verb = "Reiniciar" if rc["is_running"] else "Encender"
            actions.append({
                "action_id": "uptime_restart_container",
                "label": f"🐳 {verb} contenedor '{rc['name']}' ({rc['status']})",
                "style": "primary",
                "description": f"Inicia o reinicia '{rc['name']}' y vuelve a comprobar si {domain} responde HTTP 200.",
                "params": {"container_name": rc["name"], "domain": domain},
            })
        actions.append({
            "action_id": "ignore_domain",
            "label": f"🔕 Dar de baja / Excluir '{domain}' del monitoreo",
            "style": "secondary" if rel_containers else "primary",
            "description": (
                f"'{domain}' no resuelve en DNS o corresponde a un proyecto antiguo apagado. "
                "Al excluirlo se cerrarán sus alertas activas (puedes reactivarlo cuando quieras)."
            ) if not resolves else f"Si '{domain}' está apagado intencionalmente, exclúyelo del monitor para mantener tus KPIs reales.",
            "params": {"domain": domain},
        })
        if domain in explicit_nginx_domains:
            actions.append({
                "action_id": "nginx_remove_domain",
                "label": f"🗑️ Eliminar '{domain}' de la configuración de Nginx",
                "style": "danger",
                "description": (
                    f"Crea un respaldo de seguridad, elimina los bloques 'server_name {domain}' (y su upstream huérfano si aplica) en Nginx, "
                    f"valida con 'nginx -t' (con rollback automático si falla), recarga Nginx y cierra las alertas abiertas. "
                    f"No borra contenedores Docker ni bases de datos."
                ),
                "params": {"domain": domain},
            })

    # 3. Espacio en Disco (disk_space)
    elif kind == "disk_space":
        actions.append({
            "action_id": "disk_cleanup",
            "label": "🧹 Limpiar caché Docker e historial systemd (Seguro)",
            "style": "primary",
            "description": "Elimina imágenes huérfanas de Docker, caché de compilación y reduce logs de journald a 7 días sin tocar volúmenes ni bases de datos.",
            "params": {"target": target},
        })

    # 4. Controles del Escáner de Seguridad por Dominio
    if control in ("SOS-HDR-HSTS", "SOS-HDR-NOSNIFF", "SOS-HDR-FRAME", "SOS-HDR-SRV"):
        actions.append({
            "action_id": "nginx_hardening",
            "label": "🛡️ Aplicar Hardening Global de Cabeceras en Nginx (1-Clic)",
            "style": "primary",
            "description": "Configura HSTS, X-Content-Type-Options (nosniff), X-Frame-Options (SAMEORIGIN), Referrer-Policy, oculta versión de Nginx (server_tokens off) y asegura atributos de cookies en /etc/nginx/conf.d/sos_security_hardening.conf validando antes con 'nginx -t'. ¡Mejora todos los dominios del servidor al instante!",
            "params": {"domain": domain},
        })

    elif control == "SOS-COOKIE-01":
        actions.append({
            "action_id": "nginx_hardening",
            "label": "🍪 Asegurar Cookies HttpOnly + Secure en Nginx y proxy_mode en Odoo",
            "style": "primary",
            "description": "Activa proxy_cookie_path seguro en Nginx y verifica 'proxy_mode = True' en el contenedor Odoo asociado.",
            "params": {"domain": domain, "also_odoo_proxy": True},
        })

    elif control == "SOS-TLS-02":
        actions.append({
            "action_id": "https_redirect",
            "label": f"🔀 Activar Redirección HTTP → HTTPS (301) en {domain}",
            "style": "primary",
            "description": (
                f"Agrega un bloque 'listen 80; server_name {domain}; return 301 https://$host$request_uri;' "
                f"en /etc/nginx/conf.d/sos_https_redirects.conf validando con 'nginx -t' (sin modificar certificados SSL ni bloques wildcard)."
            ),
            "params": {"domain": domain},
        })

    elif control == "SOS-ODOO-DBMGR":
        targets = health_monitor.discover_monitored_targets()
        t_obj = next((t for t in targets if t["domain"] == domain), None)
        cname = (t_obj or {}).get("container_name") or ""
        if not cname:
            rel = _find_related_containers_for_domain(domain)
            Odoo_rel = [r for r in rel if "odoo" in r["name"].lower()]
            cname = Odoo_rel[0]["name"] if Odoo_rel else ""

        if cname:
            warn_note = _check_odoo_dbfilter_warning(cname)
            actions.append({
                "action_id": "odoo_disable_list_db",
                "label": f"🔒 Desactivar gestor público (list_db = False) en '{cname}'",
                "style": "primary",
                "description": (
                    f"Establece 'list_db = False' y 'proxy_mode = True' en el odoo.conf de '{cname}' y reinicia ese contenedor. "
                    + (f"⚠️ AVISO: {warn_note}" if warn_note else "Compatible con su dbfilter actual.")
                ),
                "params": {"container_name": cname, "domain": domain},
            })

    elif control in ("SOS-DNS-SPF", "SOS-DNS-DMARC"):
        root_dom = security_scanner._extract_root_domain(domain)
        server_ip = _detect_public_ipv4()
        actions.append({
            "action_id": "dns_assistant",
            "label": f"📋 Generar registros DNS recomendados para {root_dom}",
            "style": "secondary",
            "description": f"Muestra los registros TXT exactos de SPF (IP {server_ip}) y DMARC listos para copiar en el proveedor DNS de {root_dom}.",
            "params": {"root_domain": root_dom, "server_ip": server_ip},
        })

    return {"ok": True, "kind": kind, "target": target, "control": control, "actions": actions}


def _detect_public_ipv4() -> str:
    try:
        import socket
        for info in socket.getaddrinfo(discovery.DEFAULT_BASE_DOMAIN, None, socket.AF_INET):
            return info[4][0]
    except Exception:
        pass
    return "TU_IP_SERVIDOR"


def _check_odoo_dbfilter_warning(container_name: str) -> str:
    try:
        client = docker.from_env()
        c = client.containers.get(container_name)
        res = c.exec_run(["cat", "/etc/odoo/odoo.conf"])
        if res.exit_code == 0:
            txt = res.output.decode("utf-8", errors="ignore")
            m = re.search(r"^\s*dbfilter\s*=\s*(.+)$", txt, re.MULTILINE)
            if m and ".*" in m.group(1):
                return f"Este contenedor usa 'dbfilter = {m.group(1).strip()}' (varias BDs bajo el mismo dominio); si ocultas list_db solo podrás elegir BD pasando ?db=nombre en la URL o desde nuestro botón SSO."
    except Exception:
        pass
    return ""


# --- Ejecutores Reales de cada Acción Fix ---

def execute_nginx_hardening(domain: str = "", also_odoo_proxy: bool = False) -> Tuple[bool, str]:
    host_nginx_conf = "/hostfs/etc/nginx/nginx.conf"
    has_active_server_tokens = False
    if os.path.isfile(host_nginx_conf):
        with open(host_nginx_conf, "r", encoding="utf-8", errors="ignore") as f:
            for ln in f:
                if re.match(r"^\s*server_tokens\s+", ln):
                    has_active_server_tokens = True
                    break

    lines = [
        "# Gestionado automáticamente por SOS Cloud Control Panel",
    ]
    if not has_active_server_tokens:
        lines.append("server_tokens off;")

    lines.extend([
        'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
        'add_header X-Content-Type-Options "nosniff" always;',
        'add_header X-Frame-Options "SAMEORIGIN" always;',
        'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        'proxy_cookie_path / "/; HttpOnly; Secure; SameSite=Lax";',
        "",
    ])
    snippet_bytes = "\n".join(lines).encode("utf-8")

    target_conf = "/etc/nginx/conf.d/sos_security_hardening.conf"
    hostfs_target = "/hostfs" + target_conf
    prev_bytes = None
    if os.path.isfile(hostfs_target):
        with open(hostfs_target, "rb") as f:
            prev_bytes = f.read()

    code_w, _, err_w = _host_run(["/usr/bin/tee", target_conf], input_bytes=snippet_bytes)
    if code_w != 0:
        return False, f"No se pudo escribir {target_conf}: {err_w}"

    # Validar sintaxis de Nginx antes de recargar; si falla hacer rollback inmediato
    code_t, out_t, err_t = _host_run(["/usr/sbin/nginx", "-t"])
    if code_t != 0:
        if prev_bytes is not None:
            _host_run(["/usr/bin/tee", target_conf], input_bytes=prev_bytes)
        else:
            _host_run(["/bin/rm", "-f", target_conf])
        return False, f"Rollback aplicado porque 'nginx -t' reportó conflicto: {(err_t or out_t)[:220]}"

    code_r, _, err_r = _host_run(["/bin/systemctl", "reload", "nginx"])
    if code_r != 0:
        _host_run(["/usr/sbin/nginx", "-s", "reload"])

    if also_odoo_proxy and domain:
        targets = health_monitor.discover_monitored_targets()
        t_obj = next((t for t in targets if t["domain"] == domain), None)
        if t_obj and t_obj.get("container_name"):
            _upsert_odoo_conf_keys(t_obj["container_name"], {"proxy_mode": "True"})

    # Re-escanear el dominio solicitado (o todos en segundo plano si es global)
    if domain:
        targets = health_monitor.discover_monitored_targets()
        t_obj = next((t for t in targets if t["domain"] == domain), None)
        if t_obj:
            security_scanner.scan_single_target(t_obj)

    return True, "Hardening de cabeceras y cookies aplicado en Nginx ('nginx -t' OK y recargado sin cortes)."


def _upsert_odoo_conf_keys(container_name: str, updates: Dict[str, str]) -> Tuple[bool, str]:
    client = docker.from_env()
    c = client.containers.get(container_name)
    mounts = c.attrs.get("Mounts") or []

    # Detectar ruta de odoo.conf
    conf_path = "/etc/odoo/odoo.conf"
    args = (c.attrs.get("Config", {}).get("Entrypoint") or []) + (c.attrs.get("Config", {}).get("Cmd") or [])
    for i, a in enumerate(args):
        if a in ("-c", "--config") and i + 1 < len(args):
            conf_path = args[i + 1]
            break
        if str(a).startswith("--config="):
            conf_path = str(a).split("=", 1)[1]
            break

    res = c.exec_run(["cat", conf_path], user="root")
    if res.exit_code != 0:
        return False, f"No se pudo leer {conf_path} en {container_name}."

    lines = res.output.decode("utf-8", errors="replace").splitlines()
    remaining = dict(updates)
    new_lines = []
    for ln in lines:
        replaced = False
        for k, val in list(remaining.items()):
            if re.match(rf"^\s*{re.escape(k)}\s*=", ln):
                new_lines.append(f"{k} = {val}")
                remaining.pop(k)
                replaced = True
                break
        if not replaced:
            new_lines.append(ln)

    if remaining:
        out_lines = []
        inserted = False
        for ln in new_lines:
            out_lines.append(ln)
            if not inserted and ln.strip().lower() == "[options]":
                for k, val in remaining.items():
                    out_lines.append(f"{k} = {val}")
                inserted = True
        if not inserted:
            for k, val in remaining.items():
                out_lines.append(f"{k} = {val}")
        new_lines = out_lines

    final_bytes = ("\n".join(new_lines) + "\n").encode("utf-8")

    # Verificar si conf_path es un bind mount en el host para persistencia total
    host_bind = None
    c_norm = os.path.normpath(conf_path)
    for m in mounts:
        dest = os.path.normpath(m.get("Destination") or "")
        src = m.get("Source") or ""
        if dest and src and (c_norm == dest or c_norm.startswith(dest + "/")):
            rel = os.path.relpath(c_norm, dest)
            host_bind = src if rel == "." else os.path.join(src, rel)
            break

    if host_bind and os.path.isfile(os.path.join("/hostfs", host_bind.lstrip("/"))):
        _host_run(["/usr/bin/tee", host_bind], input_bytes=final_bytes)
    else:
        sock_exec = client.api.exec_create(c.id, ["tee", conf_path], user="root", stdin=True, stdout=True, stderr=True)["Id"]
        s = client.api.exec_start(sock_exec, socket=True)
        raw_s = getattr(s, "_sock", s)
        raw_s.sendall(final_bytes)
        raw_s.close()

    c.restart(timeout=12)
    time.sleep(4)
    return True, f"Configuración actualizada ({', '.join(f'{k}={v}' for k, v in updates.items())}) y contenedor '{container_name}' reiniciado."


def execute_odoo_disable_list_db(container_name: str, domain: str = "") -> Tuple[bool, str]:
    ok, msg = _upsert_odoo_conf_keys(container_name, {"list_db": "False", "proxy_mode": "True"})
    if ok and domain:
        # Esperar hasta 14s a que Odoo termine de arrancar tras el reinicio antes de re-escanear
        import urllib.request
        for _ in range(7):
            try:
                req = urllib.request.Request(f"https://{domain}/web/login", method="HEAD")
                with urllib.request.urlopen(req, timeout=2):
                    break
            except Exception:
                time.sleep(2)
        targets = health_monitor.discover_monitored_targets()
        t_obj = next((t for t in targets if t["domain"] == domain), None)
        if t_obj:
            security_scanner.scan_single_target(t_obj)
    return ok, msg


def execute_ssl_renew_cert(cert_name: str, domain: str = "") -> Tuple[bool, str]:
    code, out, err = _host_run(
        ["/usr/bin/certbot", "renew", "--cert-name", cert_name, "--force-renewal", "--non-interactive"],
        timeout=120,
    )
    if code != 0:
        return False, f"Certbot reportó error renovando '{cert_name}': {(err or out)[-260:]}"

    _host_run(["/bin/systemctl", "reload", "nginx"])
    health_monitor.run_ssl_checks()
    if domain:
        targets = health_monitor.discover_monitored_targets()
        t_obj = next((t for t in targets if t["domain"] == domain), None)
        if t_obj:
            security_scanner.scan_single_target(t_obj)
    return True, f"Certificado '{cert_name}' renovado por 90 días y Nginx recargado."


def _snapshot_nginx_wildcard_ssl_blocks() -> Dict[str, List[Dict[str, Any]]]:
    """Guarda las directivas ssl_certificate* de cada bloque server_name *... en Nginx antes de ejecutar Certbot."""
    snap: Dict[str, List[Dict[str, Any]]] = {}
    for host_path, container_path in _iter_host_nginx_files():
        try:
            with open(container_path, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
        except Exception:
            continue
        wc_blocks = []
        for hdr, body in discovery._extract_nginx_blocks(txt, "server"):
            if hdr:
                continue
            snames = re.findall(r"server_name\s+([^;]+);", body)
            wc_names = [s.strip().lower() for sn in snames for s in sn.split() if s.strip().startswith("*.")]
            if not wc_names:
                continue
            ssl_lines = [
                ln for ln in body.splitlines()
                if re.match(r"^\s*ssl_(certificate|certificate_key|trusted_certificate)\s+", ln)
            ]
            if ssl_lines:
                wc_blocks.append({
                    "wildcards": sorted(set(wc_names)),
                    "ssl_lines": ssl_lines,
                })
        if wc_blocks:
            snap[host_path] = wc_blocks
    return snap


def _restore_modified_wildcard_ssl_blocks(snap: Dict[str, List[Dict[str, Any]]]) -> List[str]:
    """Si Certbot modificó algún bloque server_name *... en Nginx, restaura sus directivas SSL wildcard originales."""
    restored: List[str] = []
    for host_path, saved_blocks in snap.items():
        container_path = os.path.join("/hostfs", host_path.lstrip("/"))
        if not os.path.isfile(container_path):
            continue
        try:
            with open(container_path, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
        except Exception:
            continue

        new_txt = txt
        changed = False
        for saved in saved_blocks:
            target_wcs = saved["wildcards"]
            orig_ssl_lines = saved["ssl_lines"]
            for hdr, body in discovery._extract_nginx_blocks(new_txt, "server"):
                if hdr:
                    continue
                snames = re.findall(r"server_name\s+([^;]+);", body)
                wc_names = sorted({s.strip().lower() for sn in snames for s in sn.split() if s.strip().startswith("*.")})
                if wc_names != target_wcs:
                    continue
                cur_ssl_lines = [
                    ln for ln in body.splitlines()
                    if re.match(r"^\s*ssl_(certificate|certificate_key|trusted_certificate)\s+", ln)
                ]
                if cur_ssl_lines != orig_ssl_lines:
                    # Reemplazar las líneas ssl_certificate* del bloque wildcard por las originales
                    filtered_lines = [
                        ln for ln in body.splitlines()
                        if not re.match(r"^\s*ssl_(certificate|certificate_key|trusted_certificate)\s+", ln)
                    ]
                    # Insertar justo después de server_name
                    rebuilt_lines = []
                    inserted = False
                    for ln in filtered_lines:
                        rebuilt_lines.append(ln)
                        if not inserted and "server_name" in ln:
                            rebuilt_lines.extend(orig_ssl_lines)
                            inserted = True
                    if not inserted:
                        rebuilt_lines.extend(orig_ssl_lines)
                    rebuilt_body = "\n".join(rebuilt_lines)
                    new_txt = new_txt.replace(body, rebuilt_body, 1)
                    changed = True
                    restored.extend(target_wcs)
                    break

        if changed:
            _host_run(["/usr/bin/tee", host_path], input_bytes=new_txt.encode("utf-8"))
            t_code, _, _ = _host_run(["/usr/sbin/nginx", "-t"])
            if t_code != 0:
                _host_run(["/usr/bin/tee", host_path], input_bytes=txt.encode("utf-8"))
                restored.clear()
    return sorted(set(restored))


def execute_ssl_issue_http01(domain: str, domains: Optional[List[str]] = None) -> Tuple[bool, str]:
    clean_dom = (domain or "").strip().lower()
    raw_list = [str(d).strip().lower() for d in (domains or []) if str(d).strip()]
    if not raw_list:
        raw_list = _get_nginx_sibling_domains(clean_dom)
    if clean_dom and clean_dom not in raw_list:
        raw_list.insert(0, clean_dom)

    # Filtrar solo dominios que resuelven en DNS para evitar fallos de Certbot por alias muertos
    resolvable = [d for d in dict.fromkeys(raw_list) if health_monitor._resolves_in_dns(d)]
    target_domains = sorted(resolvable or ([clean_dom] if clean_dom else []), key=lambda x: (x.startswith("www."), len(x), x))
    if not target_domains:
        return False, "No se especificó ningún dominio válido para emitir el certificado SSL."

    # Guardrail crítico: NUNCA ejecutar certbot --nginx sobre un dominio servido por un bloque wildcard (*.base)
    # sin su propio bloque server_name, porque Certbot sobrescribiría el SSL del bloque wildcard dañando todos los demás sitios.
    for dom in target_domains:
        ctx = _inspect_nginx_ssl_context(dom)
        if ctx["served_by_wildcard_block"]:
            wc_name = ctx["matching_wildcard_blocks"][0]["wildcard"]
            return (
                False,
                f"Bloqueado por seguridad: '{dom}' está atendido por el bloque wildcard '{wc_name}' en Nginx sin bloque server_name propio. "
                f"Emitir un SSL individual sobrescribiría el wildcard y dañaría los demás subdominios. Renueve el certificado Wildcard '{wc_name}' en su lugar.",
            )

    wildcard_snap = _snapshot_nginx_wildcard_ssl_blocks()

    primary = target_domains[0]
    cmd = ["/usr/bin/certbot", "--nginx"]
    for d in target_domains:
        cmd.extend(["-d", d])
    cmd.extend([
        "--cert-name",
        primary,
        "--expand",
        "--non-interactive",
        "--agree-tos",
        "--register-unsafely-without-email",
        "--redirect",
    ])

    code, out, err = _host_run(cmd, timeout=150)
    restored_wcs = _restore_modified_wildcard_ssl_blocks(wildcard_snap)

    if code != 0:
        return False, f"Certbot HTTP-01 falló para '{', '.join(target_domains)}': {(err or out)[-260:]}"

    _host_run(["/bin/systemctl", "reload", "nginx"])
    health_monitor.run_ssl_checks()
    targets = health_monitor.discover_monitored_targets()
    for dom in target_domains:
        t_obj = next((t for t in targets if t["domain"] == dom), None)
        if t_obj:
            security_scanner.scan_single_target(t_obj)

    wc_note = f" (protección activa: bloque wildcard {', '.join(restored_wcs)} preservado intacto)" if restored_wcs else ""
    if len(target_domains) > 1:
        return True, f"Certificado SSL multi-dominio (SAN) unificado e instalado para {', '.join(target_domains)} (--cert-name {primary}).{wc_note}"
    return True, f"Certificado SSL auto-renovable instalado exitosamente en '{primary}'.{wc_note}"


def execute_ssl_unify_san(domain: str, domains: Optional[List[str]] = None) -> Tuple[bool, str]:
    return execute_ssl_issue_http01(domain=domain, domains=domains)


def execute_https_redirect(domain: str) -> Tuple[bool, str]:
    """Configura redirección HTTP (80) -> HTTPS (301) pura en Nginx sin tocar certificados SSL ni bloques wildcard."""
    dom = health_monitor._clean_domain(domain)
    if not dom or dom.startswith("*."):
        return False, "Dominio inválido para redirección HTTP → HTTPS."

    conf_host_path = "/etc/nginx/conf.d/sos_https_redirects.conf"
    conf_container_path = f"/hostfs{conf_host_path}"
    orig_txt = ""
    if os.path.isfile(conf_container_path):
        try:
            with open(conf_container_path, "r", encoding="utf-8", errors="ignore") as f:
                orig_txt = f.read()
        except Exception:
            orig_txt = ""

    # Evitar duplicar si ya existe un bloque para este dominio en sos_https_redirects.conf
    already_present = bool(re.search(rf"(?m)^\s*server_name\s+[^;]*\b{re.escape(dom)}\b[^;]*;", orig_txt))
    if not already_present:
        header = "# Managed by SOS Cloud Control Panel — Redirecciones HTTP -> HTTPS (301)\n"
        base_txt = orig_txt if orig_txt.strip() else header
        if not base_txt.endswith("\n"):
            base_txt += "\n"
        new_block = (
            f"\nserver {{\n"
            f"    listen 80;\n"
            f"    server_name {dom};\n"
            f"    return 301 https://$host$request_uri;\n"
            f"}}\n"
        )
        new_txt = base_txt + new_block
        _host_run(["/usr/bin/tee", conf_host_path], input_bytes=new_txt.encode("utf-8"))

        t_code, t_out, t_err = _host_run(["/usr/sbin/nginx", "-t"])
        if t_code != 0:
            if orig_txt:
                _host_run(["/usr/bin/tee", conf_host_path], input_bytes=orig_txt.encode("utf-8"))
            else:
                _host_run(["/bin/rm", "-f", conf_host_path])
            return False, f"Rollback automático aplicado porque 'nginx -t' falló: {(t_err or t_out)[-240:]}"

        _host_run(["/bin/systemctl", "reload", "nginx"])

    targets = health_monitor.discover_monitored_targets()
    t_obj = next((t for t in targets if t["domain"] == dom), None)
    if t_obj:
        security_scanner.scan_single_target(t_obj)

    return True, f"Redirección 301 HTTP → HTTPS activada en {conf_host_path} para '{dom}', validada con 'nginx -t' y Nginx recargado."


# --- Asistente Guiado Wildcard DNS-01 en 2 Pasos (sin SSH) ---

def start_wildcard_dns_challenge(base_domain: str, cert_name: str = "") -> Dict[str, Any]:
    """Lanza Certbot manual DNS-01 en segundo plano en el host y captura los valores TXT requeridos."""
    clean_base = re.sub(r"[^a-z0-9.\-]", "", base_domain.lower().strip("."))
    if not clean_base or "." not in clean_base:
        return {"ok": False, "message": "Dominio base inválido."}

    # Detectar el cert_name real en uso (ej. puntosdeventa.co-0001) para renovar el certificado activo en Nginx
    resolved_cert_name = re.sub(r"[^a-zA-Z0-9.\-_]", "", (cert_name or "").strip())
    if not resolved_cert_name:
        info = _find_certbot_renewal_info(f"www.{clean_base}")
        if info.get("is_wildcard") and info.get("cert_name"):
            resolved_cert_name = info["cert_name"]
    resolved_cert_name = resolved_cert_name or clean_base

    # Terminar proceso certbot previo si quedó esperando confirmación y limpiar directorio
    _host_run([
        "/bin/sh",
        "-c",
        f"if [ -f {WILDCARD_STATE_DIR}/pid ]; then kill $(cat {WILDCARD_STATE_DIR}/pid) 2>/dev/null || true; fi; rm -rf {WILDCARD_STATE_DIR} && mkdir -p {WILDCARD_STATE_DIR}",
    ])

    auth_hook_script = f"""#!/bin/sh
echo "$CERTBOT_VALIDATION" >> {WILDCARD_STATE_DIR}/tokens.txt
i=0
while [ ! -f {WILDCARD_STATE_DIR}/continue ] && [ $i -lt 600 ]; do
    sleep 1
    i=$((i + 1))
done
if [ ! -f {WILDCARD_STATE_DIR}/continue ]; then
    exit 1
fi
sleep 2
"""
    cleanup_hook_script = f"""#!/bin/sh
rm -f {WILDCARD_STATE_DIR}/tokens.txt
"""
    _host_run(["/usr/bin/tee", f"{WILDCARD_STATE_DIR}/auth_hook.sh"], input_bytes=auth_hook_script.encode("utf-8"))
    _host_run(["/usr/bin/tee", f"{WILDCARD_STATE_DIR}/cleanup_hook.sh"], input_bytes=cleanup_hook_script.encode("utf-8"))
    _host_run(["/bin/chmod", "+x", f"{WILDCARD_STATE_DIR}/auth_hook.sh", f"{WILDCARD_STATE_DIR}/cleanup_hook.sh"])

    # Lanzar certbot en background en el host registrando su salida en certbot.log
    bg_cmd = (
        f"nohup /usr/bin/certbot certonly --manual --preferred-challenges dns "
        f"--manual-auth-hook {WILDCARD_STATE_DIR}/auth_hook.sh "
        f"--manual-cleanup-hook {WILDCARD_STATE_DIR}/cleanup_hook.sh "
        f"--non-interactive --agree-tos --manual-public-ip-logging-ok "
        f"--register-unsafely-without-email --force-renewal "
        f"--cert-name {resolved_cert_name} -d '*.{clean_base}' -d '{clean_base}' "
        f"> {WILDCARD_STATE_DIR}/certbot.log 2>&1 & echo $! > {WILDCARD_STATE_DIR}/pid"
    )
    _host_run(["/bin/sh", "-c", bg_cmd])

    # Esperar hasta 15s a que Let's Encrypt entregue el/los desafío(s) TXT
    tokens: List[str] = []
    tokens_file = f"/hostfs{WILDCARD_STATE_DIR}/tokens.txt"
    log_file = f"/hostfs{WILDCARD_STATE_DIR}/certbot.log"
    for _ in range(30):
        time.sleep(0.5)
        if os.path.isfile(tokens_file):
            with open(tokens_file, "r", encoding="utf-8") as f:
                vals = [ln.strip() for ln in f.read().splitlines() if ln.strip()]
            # Con -d *.dom -d dom, Certbot ejecuta el hook para el 1er dominio y espera;
            # si ambos comparten o requieren 2 tokens secuenciales, capturamos el actual
            if vals:
                tokens = vals
                break

    if not tokens:
        err_log = ""
        if os.path.isfile(log_file):
            with open(log_file, "r", encoding="utf-8", errors="ignore") as f:
                err_log = f.read()[-300:]
        return {"ok": False, "message": f"Let's Encrypt no entregó desafío TXT: {err_log or 'verifique límite de intentos Let’s Encrypt.'}"}

    return {
        "ok": True,
        "base_domain": clean_base,
        "txt_host": f"_acme-challenge.{clean_base}",
        "txt_values": tokens,
        "step": 1,
        "message": f"Agregue el registro TXT en su proveedor DNS para '_acme-challenge.{clean_base}' con el valor indicado y luego pulse 'Verificar y Continuar'.",
    }


def _check_txt_propagated(txt_fqdn: str, expected_val: str) -> bool:
    for ns in ("8.8.8.8", "1.1.1.1"):
        try:
            res = dns.resolver.Resolver(configure=False)
            res.nameservers = [ns]
            res.lifetime = 3.0
            ans = res.resolve(txt_fqdn, "TXT")
            found = ["".join(s.decode("utf-8", "ignore") if isinstance(s, bytes) else str(s) for s in r.strings) for r in ans]
            if expected_val in found:
                return True
        except Exception:
            continue
    return False


def complete_wildcard_dns_challenge(base_domain: str, force: bool = False) -> Dict[str, Any]:
    clean_base = re.sub(r"[^a-z0-9.\-]", "", base_domain.lower().strip("."))
    tokens_file = f"/hostfs{WILDCARD_STATE_DIR}/tokens.txt"
    log_file = f"/hostfs{WILDCARD_STATE_DIR}/certbot.log"
    txt_fqdn = f"_acme-challenge.{clean_base}"

    vals: List[str] = []
    if os.path.isfile(tokens_file):
        with open(tokens_file, "r", encoding="utf-8") as f:
            vals = [ln.strip() for ln in f.read().splitlines() if ln.strip()]
        if vals and not force:
            if not _check_txt_propagated(txt_fqdn, vals[-1]):
                return {
                    "ok": False,
                    "needs_wait": True,
                    "txt_host": txt_fqdn,
                    "txt_values": vals,
                    "message": f"El valor TXT aún no aparece propagado en DNS público (8.8.8.8 / 1.1.1.1). Espere 30–60 segundos y vuelva a pulsar.",
                }

    count_before = len(vals) if os.path.isfile(tokens_file) else 0
    # Liberar el hook actual creando 'continue' temporalmente; si Certbot pide un 2do token para el dominio raíz, quitamos continue tras 1.5s!
    _host_run(["/usr/bin/touch", f"{WILDCARD_STATE_DIR}/continue"])
    time.sleep(2.5)
    _host_run(["/bin/rm", "-f", f"{WILDCARD_STATE_DIR}/continue"])

    # Esperar si aparece un segundo token (para el par *.dominio + dominio) o si Certbot ya terminó!
    for _ in range(36):
        time.sleep(1.0)
        if os.path.isfile(tokens_file):
            with open(tokens_file, "r", encoding="utf-8") as f:
                now_vals = [ln.strip() for ln in f.read().splitlines() if ln.strip()]
            if len(now_vals) > count_before:
                return {
                    "ok": True,
                    "step": 2,
                    "second_token_required": True,
                    "base_domain": clean_base,
                    "txt_host": txt_fqdn,
                    "txt_values": [now_vals[-1]],
                    "message": "Paso 1 validado. Let's Encrypt solicita un 2do valor TXT para cubrir también el dominio raíz (agregue o reemplace el TXT con este nuevo valor y pulse 'Finalizar Renovación'):",
                }

        # Verificar si el proceso PID de certbot ya finalizó
        c_pid, out_pid, _ = _host_run(["/bin/sh", "-c", f"cat {WILDCARD_STATE_DIR}/pid 2>/dev/null"])
        if out_pid.strip().isdigit():
            c_alive, _, _ = _host_run(["/bin/kill", "-0", out_pid.strip()])
            if c_alive != 0:
                break

    log_txt = ""
    if os.path.isfile(log_file):
        with open(log_file, "r", encoding="utf-8", errors="ignore") as f:
            log_txt = f.read()

    if "Successfully received certificate" in log_txt or "Congratulations!" in log_txt:
        _host_run(["/bin/systemctl", "reload", "nginx"])
        health_monitor.run_ssl_checks()
        return {
            "ok": True,
            "completed": True,
            "message": f"¡Certificado Wildcard '*.{clean_base}' renovado por 90 días, Nginx recargado y alertas SSL cerradas!",
        }

    return {
        "ok": False,
        "message": f"Certbot no pudo completar la validación: {log_txt[-320:].strip() or 'sin detalle'}",
    }


# --- Reparación de Uptime, Dominios Inactivos y Disco ---

def execute_uptime_restart_container(container_name: str, domain: str) -> Tuple[bool, str]:
    try:
        client = docker.from_env()
        c = client.containers.get(container_name)
        # Si pertenece a un proyecto docker-compose y su BD compañera está detenida, encenderla también
        proj = (c.attrs.get("Config", {}).get("Labels") or {}).get("com.docker.compose.project", "")
        if proj:
            for other in client.containers.list(all=True, filters={"label": f"com.docker.compose.project={proj}"}):
                if other.name != c.name and "postgres" in other.name.lower() and other.status != "running":
                    other.start()
                    time.sleep(2)

        if c.status == "running":
            c.restart(timeout=12)
        else:
            c.start()
        time.sleep(5)
        health_monitor.run_uptime_checks()
        return True, f"Contenedor '{container_name}' iniciado/reiniciado y sondeo de '{domain}' actualizado."
    except Exception as exc:
        return False, f"Error operando contenedor '{container_name}': {exc}"


def execute_ignore_inactive_domain(domain: str) -> Tuple[bool, str]:
    clean = health_monitor._clean_domain(domain)
    if not clean:
        return False, "Dominio inválido."
    health_monitor.add_ignored_domain(clean)
    # Cerrar incidentes abiertos de ese dominio inmediatamente
    storage.resolve_open_incident(f"uptime:{clean}", "Dominio excluido del monitoreo activo por el administrador.")
    storage.resolve_open_incident(f"ssl:{clean}", "Dominio excluido del monitoreo activo por el administrador.")
    return True, f"Dominio '{clean}' excluido del monitoreo y sus incidentes abiertos fueron cerrados."


def execute_restore_ignored_domain(domain: str) -> Tuple[bool, str]:
    clean = health_monitor._clean_domain(domain)
    health_monitor.remove_ignored_domain(clean)
    return True, f"Dominio '{clean}' reincorporado al monitoreo activo."


def _find_nginx_block_spans(content: str, keyword: str) -> List[Tuple[int, int, str, str]]:
    """Retorna lista de (start_idx, end_idx, header, body) para bloques Nginx de nivel superior."""
    spans: List[Tuple[int, int, str, str]] = []
    pattern = re.compile(rf"(?m)^[ \t]*{keyword}\b([^{{;\n]*)\{{")
    idx = 0
    n = len(content)
    while idx < n:
        m = pattern.search(content, idx)
        if not m:
            break
        start_idx = m.start()
        header = m.group(1).strip()
        brace_start = m.end() - 1
        depth = 0
        pos = brace_start
        while pos < n:
            ch = content[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end_idx = pos + 1
                    while end_idx < n and content[end_idx] in (" ", "\t"):
                        end_idx += 1
                    if end_idx < n and content[end_idx] == "\n":
                        end_idx += 1
                    spans.append((start_idx, end_idx, header, content[brace_start + 1 : pos]))
                    idx = end_idx
                    break
            pos += 1
        else:
            break
    return spans


def _strip_domain_from_nginx_content(content: str, target_domain: str, panel_port: str) -> Tuple[str, int, List[str]]:
    """Elimina bloques server {} de target_domain (o solo ese alias si comparte bloque) y upstreams huérfanos."""
    dom_l = target_domain.lower()
    spans = _find_nginx_block_spans(content, "server")
    removed_count = 0
    referenced_upstreams: List[str] = []
    replacements: List[Tuple[int, int, str]] = []

    for start_idx, end_idx, header, body in spans:
        if header:
            continue
        clean_body = "\n".join(ln for ln in body.splitlines() if not ln.lstrip().startswith("#"))
        # Nunca tocar el bloque del propio panel de control
        if panel_port and re.search(rf"proxy_pass\s+https?://[^:;/\s]+:{re.escape(panel_port)}\b", clean_body):
            continue

        snames: List[str] = []
        for sn in re.findall(r"server_name\s+([^;]+);", clean_body):
            for tok in sn.split():
                t_l = tok.strip().lower()
                if t_l and t_l != "_":
                    snames.append(t_l)
        if dom_l not in snames:
            continue

        # Si el bloque tiene un wildcard, nunca borrarlo
        if any(s.startswith("*.") for s in snames):
            continue

        other_doms = [s for s in dict.fromkeys(snames) if s != dom_l]
        if not other_doms:
            # Bloque exclusivo para este dominio: eliminar el bloque completo
            replacements.append((start_idx, end_idx, ""))
            removed_count += 1
            for up_ref in re.findall(r"proxy_pass\s+https?://([A-Za-z0-9_.\-]+)\s*[;/]", clean_body):
                if up_ref not in ("127.0.0.1", "localhost") and up_ref not in referenced_upstreams:
                    referenced_upstreams.append(up_ref)
        else:
            # Bloque compartido con otros alias: quitar solo target_domain de server_name
            block_txt = content[start_idx:end_idx]
            new_block_txt = re.sub(
                r"(server_name\s+)([^;]+)(;)",
                lambda m: m.group(1) + " ".join(tok for tok in m.group(2).split() if tok.strip().lower() != dom_l) + m.group(3),
                block_txt,
            )
            if new_block_txt != block_txt:
                replacements.append((start_idx, end_idx, new_block_txt))
                removed_count += 1

    if not replacements:
        return content, 0, []

    new_content = content
    for start_idx, end_idx, rep in sorted(replacements, key=lambda x: x[0], reverse=True):
        new_content = new_content[:start_idx] + rep + new_content[end_idx:]

    # Eliminar upstreams huérfanos que solo usaba el bloque eliminado
    removed_upstreams: List[str] = []
    if referenced_upstreams:
        clean_remaining = "\n".join(ln for ln in new_content.splitlines() if not ln.lstrip().startswith("#"))
        up_spans = _find_nginx_block_spans(new_content, "upstream")
        up_reps: List[Tuple[int, int, str]] = []
        for start_idx, end_idx, header, _ in up_spans:
            up_name = header.split()[0].strip() if header else ""
            if up_name in referenced_upstreams:
                if not re.search(rf"proxy_pass\s+https?://{re.escape(up_name)}\b", clean_remaining):
                    up_reps.append((start_idx, end_idx, ""))
                    removed_upstreams.append(up_name)
        for start_idx, end_idx, rep in sorted(up_reps, key=lambda x: x[0], reverse=True):
            new_content = new_content[:start_idx] + rep + new_content[end_idx:]

    # Compactar saltos de línea excesivos
    new_content = re.sub(r"\n{4,}", "\n\n\n", new_content)
    return new_content, removed_count, removed_upstreams


def execute_nginx_remove_domain(domain: str) -> Tuple[bool, str]:
    """Elimina los bloques server {} de un dominio inactivo en Nginx con respaldo y rollback automático."""
    dom = health_monitor._clean_domain(domain)
    if not dom or dom.startswith("*."):
        return False, "Dominio inválido o wildcard protegido."

    panel_port = os.environ.get("PANEL_PORT", "8095").strip()
    ts = time.strftime("%Y%m%d-%H%M%S")
    modified_files: List[Tuple[str, str, str]] = []  # (host_path, orig_txt, backup_path)
    total_blocks = 0
    total_upstreams: List[str] = []

    for host_path, container_path in _iter_host_nginx_files():
        try:
            with open(container_path, "r", encoding="utf-8", errors="ignore") as f:
                orig_txt = f.read()
        except Exception:
            continue

        new_txt, removed_n, removed_ups = _strip_domain_from_nginx_content(orig_txt, dom, panel_port)
        if removed_n <= 0:
            continue

        backup_path = f"{host_path}.bak-sos-{ts}"
        _host_run(["/bin/cp", "-a", host_path, backup_path])
        _host_run(["/usr/bin/tee", host_path], input_bytes=new_txt.encode("utf-8"))
        modified_files.append((host_path, orig_txt, backup_path))
        total_blocks += removed_n
        total_upstreams.extend(removed_ups)

    if not modified_files:
        return False, f"No se encontró ningún bloque editable para '{dom}' en Nginx (o está protegido)."

    t_code, t_out, t_err = _host_run(["/usr/sbin/nginx", "-t"])
    if t_code != 0:
        for host_path, orig_txt, _ in modified_files:
            _host_run(["/usr/bin/tee", host_path], input_bytes=orig_txt.encode("utf-8"))
        return False, f"Rollback automático aplicado porque 'nginx -t' falló: {(t_err or t_out)[-240:]}"

    _host_run(["/bin/systemctl", "reload", "nginx"])
    storage.resolve_open_incident(f"uptime:{dom}", "Bloque eliminado de Nginx desde el panel de control.")
    storage.resolve_open_incident(f"ssl:{dom}", "Bloque eliminado de Nginx desde el panel de control.")
    health_monitor.discover_monitored_targets(force_refresh=True)

    up_note = f" y upstream(s) {', '.join(total_upstreams)}" if total_upstreams else ""
    baks = ", ".join(b for _, _, b in modified_files)
    return (
        True,
        f"Se eliminaron {total_blocks} bloque(s) de '{dom}'{up_note} en Nginx, validado con 'nginx -t' y recargado. Respaldo guardado en: {baks}",
    )


def execute_disk_cleanup() -> Tuple[bool, str]:
    _, out1, _ = _host_run(["/usr/bin/docker", "image", "prune", "-f"], timeout=60)
    _, out2, _ = _host_run(["/usr/bin/docker", "builder", "prune", "-f"], timeout=60)
    _, out3, _ = _host_run(["/usr/bin/journalctl", "--vacuum-time=7d"], timeout=30)
    health_monitor.run_host_threshold_checks()
    summary = " | ".join(x.splitlines()[-1] for x in (out1, out2, out3) if x.strip())
    return True, f"Limpieza completada ({summary or 'cachés depurados'})."


# --- Auto-Actualización del Panel desde GitHub ---

def _detect_panel_repo_dir() -> str:
    """Detecta la ruta del repositorio del panel en el host a partir del propio contenedor."""
    client = None
    try:
        client = docker.from_env()
        candidates = [
            os.environ.get("PANEL_CONTAINER_NAME", "sos_cloud_panel"),
            os.environ.get("HOSTNAME", ""),
        ]
        me = None
        for cname in candidates:
            if not cname:
                continue
            try:
                me = client.containers.get(cname)
                break
            except Exception:
                continue
        if me is not None:
            labels = (me.attrs.get("Config") or {}).get("Labels") or {}
            wdir = (labels.get("com.docker.compose.project.working_dir") or "").strip()
            if wdir and os.path.isdir(os.path.join("/hostfs", wdir.lstrip("/"))):
                return wdir
            for mnt in (me.attrs.get("Mounts") or []):
                if mnt.get("Destination") == "/app/data" and mnt.get("Source"):
                    parent = os.path.dirname(str(mnt["Source"]).rstrip("/"))
                    if parent and os.path.isdir(os.path.join("/hostfs", parent.lstrip("/"))):
                        return parent
    except Exception:
        pass
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
    return ""


def get_panel_update_status() -> Dict[str, Any]:
    """Consulta GitHub (git fetch) y compara el commit actual del panel con origin/<rama>."""
    repo_dir = _detect_panel_repo_dir()
    if not repo_dir:
        return {"ok": False, "message": "No se pudo detectar el directorio del repositorio del panel en el host."}

    git_dir = os.path.join("/hostfs", repo_dir.lstrip("/"), ".git")
    if not os.path.exists(git_dir):
        return {"ok": False, "repo_dir": repo_dir, "message": f"El directorio '{repo_dir}' no es un repositorio Git."}

    c_br, br_out, _ = _host_run(["/usr/bin/git", "-C", repo_dir, "rev-parse", "--abbrev-ref", "HEAD"], timeout=15)
    branch = br_out.strip() if (c_br == 0 and br_out.strip() and br_out.strip() != "HEAD") else "main"

    _, remote_url, _ = _host_run(["/usr/bin/git", "-C", repo_dir, "remote", "get-url", "origin"], timeout=15)
    f_code, f_out, f_err = _host_run(["/usr/bin/git", "-C", repo_dir, "fetch", "origin", branch], timeout=45)
    if f_code != 0:
        return {
            "ok": False,
            "repo_dir": repo_dir,
            "branch": branch,
            "remote_url": remote_url.strip(),
            "message": f"No se pudo consultar GitHub (git fetch): {(f_err or f_out)[-240:]}",
        }

    _, cur_info, _ = _host_run(["/usr/bin/git", "-C", repo_dir, "log", "-1", "--format=%h|%s|%ci", "HEAD"], timeout=15)
    cur_parts = (cur_info.strip().split("|", 2) + ["", "", ""])[:3]

    _, rem_info, _ = _host_run(["/usr/bin/git", "-C", repo_dir, "log", "-1", "--format=%h|%s|%ci", f"origin/{branch}"], timeout=15)
    rem_parts = (rem_info.strip().split("|", 2) + ["", "", ""])[:3]

    _, behind_raw, _ = _host_run(["/usr/bin/git", "-C", repo_dir, "rev-list", "--count", f"HEAD..origin/{branch}"], timeout=15)
    behind_count = int(behind_raw.strip()) if behind_raw.strip().isdigit() else 0

    pending_commits: List[str] = []
    if behind_count > 0:
        _, log_out, _ = _host_run(["/usr/bin/git", "-C", repo_dir, "log", "--oneline", "-n", "12", f"HEAD..origin/{branch}"], timeout=15)
        pending_commits = [ln.strip() for ln in log_out.splitlines() if ln.strip()]

    _, st_out, _ = _host_run(["/usr/bin/git", "-C", repo_dir, "status", "--porcelain"], timeout=15)
    dirty_files = [ln.strip() for ln in st_out.splitlines() if ln.strip()]

    return {
        "ok": True,
        "repo_dir": repo_dir,
        "branch": branch,
        "remote_url": remote_url.strip(),
        "current_commit": cur_parts[0],
        "current_subject": cur_parts[1],
        "current_date": cur_parts[2],
        "remote_commit": rem_parts[0],
        "remote_subject": rem_parts[1],
        "behind_count": behind_count,
        "pending_commits": pending_commits,
        "has_local_changes": bool(dirty_files),
        "dirty_files": dirty_files[:10],
    }


def execute_panel_self_update(force_rebuild: bool = False) -> Dict[str, Any]:
    """Actualiza el repositorio desde GitHub (git pull --ff-only) y relanza docker compose up -d --build desacoplado en el host."""
    st = get_panel_update_status()
    if not st.get("ok"):
        return {"ok": False, "updating": False, "message": st.get("message", "No se pudo verificar el estado de Git.")}

    repo_dir = st["repo_dir"]
    branch = st["branch"]
    behind = int(st.get("behind_count") or 0)
    from_commit = st.get("current_commit", "")
    to_commit = st.get("remote_commit", from_commit)

    if behind == 0 and not force_rebuild:
        return {
            "ok": True,
            "updating": False,
            "from_commit": from_commit,
            "to_commit": to_commit,
            "message": f"El panel ya está actualizado en la última versión ({from_commit}).",
        }

    if behind > 0:
        p_code, p_out, p_err = _host_run(["/usr/bin/git", "-C", repo_dir, "pull", "--ff-only", "origin", branch], timeout=60)
        if p_code != 0:
            return {
                "ok": False,
                "updating": False,
                "message": f"Error en 'git pull --ff-only' (sin cambios aplicados al contenedor): {(p_err or p_out)[-280:]}",
            }

    # Lanzar la reconstrucción y reinicio mediante systemd-run en un cgroup propio del host (fuera del cgroup
    # de este contenedor), para que Docker no mate 'docker compose' al detener/recrear sos_cloud_panel.
    safe_dir = repo_dir.replace("'", "'\"'\"'")
    unit_name = f"sos-panel-self-update-{int(time.time())}"
    update_script = (
        f"sleep 1; cd '{safe_dir}' && "
        f"docker compose up -d --build --force-recreate > /tmp/sos_panel_update.log 2>&1"
    )
    sr_code, sr_out, sr_err = _host_run(
        [
            "/usr/bin/systemd-run",
            f"--unit={unit_name}",
            "--collect",
            "--description=SOS Cloud Panel Self-Update",
            "/bin/sh",
            "-c",
            update_script,
        ],
        timeout=20,
    )
    if sr_code != 0:
        return {
            "ok": False,
            "updating": False,
            "message": f"No se pudo programar la reconstrucción con systemd-run: {(sr_err or sr_out)[-240:]}",
        }

    return {
        "ok": True,
        "updating": True,
        "from_commit": from_commit,
        "to_commit": to_commit,
        "message": (
            f"Actualización iniciada ({from_commit} → {to_commit}). "
            f"Reconstruyendo y reiniciando el contenedor del panel en segundo plano (~15–25 s)..."
        ),
    }
