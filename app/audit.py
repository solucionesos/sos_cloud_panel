"""Registro centralizado de eventos de auditoría (fail-open) y extracción segura de IP cliente."""
import ipaddress
import logging
from typing import Optional

from fastapi import Request

import storage

_logger = logging.getLogger("sos_audit")


def _is_trusted_proxy(ip_str: str) -> bool:
    """Solo confía en cabeceras X-Forwarded-For / X-Real-IP si provienen de un proxy local o red Docker."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return ip_obj.is_loopback or ip_obj.is_private
    except ValueError:
        return False


def get_client_ip(request: Optional[Request]) -> str:
    if request is None:
        return "system"
    peer_ip = request.client.host if request.client else "unknown"
    if _is_trusted_proxy(peer_ip):
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            candidate = fwd.split(",")[0].strip()
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                pass
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            candidate = real_ip.strip()
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                pass
    return peer_ip


def log_event(
    request: Optional[Request],
    action: str,
    target: str = "",
    status: str = "ok",
    detail: str = "",
    username: Optional[str] = None,
) -> None:
    """Registra una entrada en audit_logs sin interrumpir el flujo principal ante fallos."""
    try:
        user = username
        if not user and request is not None:
            user = getattr(request.state, "username", None)
        user = user or "anonymous"
        ip = get_client_ip(request)
        storage.insert_audit_log(
            username=user,
            ip=ip,
            action=action,
            target=target,
            status=status,
            detail=detail,
        )
    except Exception as exc:
        _logger.warning("No se pudo registrar evento de auditoría (%s): %s", action, exc)
