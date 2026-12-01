"""Configuración centralizada de identidad visual (White-Label / Multi-Marca)."""
import os
from typing import Any, Dict

BRAND_THEMES: Dict[str, Dict[str, str]] = {
    "sos": {
        "theme": "sos",
        "name": "Soluciones Open Source",
        "short_name": "SOS",
        "panel_title": "Soluciones Open Source • Cloud Panel",
        "portal_suffix": "SOS Cloud",
        "tagline": "Monitoreo de Servidor, Bases de Datos Odoo & Contenedores Docker",
        "primary": "#E17726",
        "primary_hover": "#c96519",
        "primary_tint": "rgba(225, 119, 38, 0.07)",
        "primary_ring": "rgba(225, 119, 38, 0.16)",
        "secondary": "#51344D",
        "secondary_dark": "#3b2438",
        "secondary_tint": "rgba(81, 52, 77, 0.12)",
        "accent": "#E17726",
        "bg": "#f5f2f0",
        "dark": "#2e1f14",
        "muted": "#6f665f",
        "border": "#e4ded9",
        "login_bg": "radial-gradient(circle at top right, #6b4666 0%, #51344D 48%, #2a1828 100%)",
        "font_google_url": "https://fonts.googleapis.com/css2?family=Poppins:wght@400;500;600;700&family=Roboto:wght@400;500;700&display=swap",
        "font_family": "'Poppins', 'Roboto', sans-serif",
        "logo_url": "/static/logotipo.png",
        "icon_url": "/static/isotipo.png",
        "website": "https://solucionesos.com",
    },
    "tacticaweb": {
        "theme": "tacticaweb",
        "name": "Táctica Web",
        "short_name": "TW",
        "panel_title": "Táctica Web • Cloud Panel",
        "portal_suffix": "Táctica Web Cloud",
        "tagline": "Soluciones Digitales Estratégicas • Partner Odoo",
        "primary": "#BA448E",
        "primary_hover": "#9c3475",
        "primary_tint": "rgba(186, 68, 142, 0.08)",
        "primary_ring": "rgba(186, 68, 142, 0.18)",
        "secondary": "#242424",
        "secondary_dark": "#161616",
        "secondary_tint": "rgba(36, 36, 36, 0.10)",
        "accent": "#E4A900",
        "bg": "#F8F9FA",
        "dark": "#242424",
        "muted": "#6E6E6E",
        "border": "#E2E8F0",
        "login_bg": "radial-gradient(circle at top right, #5c2248 0%, #242424 52%, #141414 100%)",
        "font_google_url": "https://fonts.googleapis.com/css2?family=Montserrat:wght@400;500;600;700&display=swap",
        "font_family": "'Montserrat', 'Aptos', Arial, sans-serif",
        "logo_url": "/static/brands/tacticaweb/LOGO-TACTICA-ODOO-PNG.png",
        "icon_url": "/static/brands/tacticaweb/favicon.png",
        "website": "https://www.tacticaweb.com.co",
    },
}

_THEME_ALIASES = {
    "tactica": "tacticaweb",
    "tactica-web": "tacticaweb",
    "tactica_web": "tacticaweb",
    "tw": "tacticaweb",
    "solucionesos": "sos",
}


def get_brand_config() -> Dict[str, Any]:
    raw_theme = (os.environ.get("BRAND_THEME") or "sos").strip().lower()
    theme_key = _THEME_ALIASES.get(raw_theme, raw_theme)
    base = dict(BRAND_THEMES.get(theme_key, BRAND_THEMES["sos"]))

    # Sobreescrituras opcionales por variables de entorno
    env_overrides = {
        "name": "BRAND_NAME",
        "short_name": "BRAND_SHORT_NAME",
        "tagline": "BRAND_TAGLINE",
        "primary": "BRAND_PRIMARY",
        "primary_hover": "BRAND_PRIMARY_HOVER",
        "secondary": "BRAND_SECONDARY",
        "secondary_dark": "BRAND_SECONDARY_DARK",
        "logo_url": "BRAND_LOGO_URL",
        "icon_url": "BRAND_ICON_URL",
    }
    for key, env_var in env_overrides.items():
        val = (os.environ.get(env_var) or "").strip()
        if val:
            base[key] = val

    if os.environ.get("BRAND_NAME", "").strip():
        base["panel_title"] = f"{base['name']} • Cloud Panel"
        base["portal_suffix"] = f"{base['name']} Cloud"

    base["panel_domain"] = (os.environ.get("PANEL_DOMAIN") or "").strip()
    return base
