#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# SOS Cloud Control Panel - Script de Despliegue / Actualización
# Uso:
#   ./deploy.sh                          # Modo interactivo (crea .env si no existe)
#   ./deploy.sh --update                 # Solo git pull + reconstrucción de contenedor
#   ./deploy.sh --non-interactive        # Despliegue desatendido con autodetección
#   ./deploy.sh --non-interactive \
#     --theme tacticaweb \
#     --domain cloud.tacticaweb.com.co \
#     --nginx --ssl-email proyectos@tacticaweb.com.co
#   ./deploy.sh --skip-sso               # Omite configuración automática de SSO
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log()  { echo -e "${GREEN}[SOS-PANEL]${NC} $*"; }
warn() { echo -e "${YELLOW}[AVISO]${NC} $*"; }
err()  { echo -e "${RED}[ERROR]${NC} $*" >&2; }

MODE_UPDATE=false
NON_INTERACTIVE=false
SKIP_SSO=false
SETUP_NGINX=false
ENABLE_CROWDSEC=false
CLI_DOMAIN=""
CLI_SSL_EMAIL=""
CLI_THEME=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --update)
      MODE_UPDATE=true
      shift
      ;;
    --non-interactive|-y|--yes)
      NON_INTERACTIVE=true
      shift
      ;;
    --skip-sso)
      SKIP_SSO=true
      shift
      ;;
    --nginx)
      SETUP_NGINX=true
      shift
      ;;
    --crowdsec)
      ENABLE_CROWDSEC=true
      shift
      ;;
    --domain)
      CLI_DOMAIN="${2:-}"
      shift 2
      ;;
    --ssl-email)
      CLI_SSL_EMAIL="${2:-}"
      shift 2
      ;;
    --theme)
      CLI_THEME="${2:-}"
      shift 2
      ;;
    -h|--help)
      sed -n '4,14p' "$0"
      exit 0
      ;;
    *)
      warn "Opción desconocida ignorada: $1"
      shift
      ;;
  esac
done

# 1. Verificar dependencias
for cmd in docker openssl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    err "No se encontró '$cmd'. Instálelo antes de continuar."
    exit 1
  fi
done

if docker compose version >/dev/null 2>&1; then
  COMPOSE_CMD="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE_CMD="docker-compose"
else
  err "No se encontró 'docker compose' ni 'docker-compose'."
  exit 1
fi

# Modo actualización rápida
if [[ "$MODE_UPDATE" == "true" ]]; then
  if [[ -d .git ]]; then
    log "Actualizando código desde Git..."
    git pull --ff-only
  fi
  log "Reconstruyendo y reiniciando contenedor..."
  if [[ -f .env ]] && grep -q '^CROWDSEC_ENABLED=true' .env; then
    $COMPOSE_CMD --profile crowdsec up -d --build
  else
    $COMPOSE_CMD up -d --build
  fi
  log "Actualización completada."
  exit 0
fi

echo -e "${CYAN}"
echo "=========================================================="
echo "   SOS Cloud Control Panel - Despliegue en Servidor"
echo "=========================================================="
echo -e "${NC}"

# 2. Detectar entorno Docker y PostgreSQL existente
DETECTED_NET=$(docker network ls --format '{{.Name}}' | grep -E 'odoo|pg' | head -n 1 || true)
DETECTED_NET="${DETECTED_NET:-odoo-net}"

ALL_PG_CONTAINERS=$(docker ps --format '{{.Names}}' | grep -i 'postgres' | paste -sd ',' - || true)
PG_COUNT=$(docker ps --format '{{.Names}}' | grep -ic 'postgres' || true)
DETECTED_PG=$(echo "$ALL_PG_CONTAINERS" | cut -d',' -f1)
DETECTED_PG="${DETECTED_PG:-host.docker.internal}"

if [[ "${PG_COUNT:-0}" -gt 1 ]]; then
  log "Detectados $PG_COUNT contenedores PostgreSQL ($ALL_PG_CONTAINERS). Se activará descubrimiento Multi-PostgreSQL automático."
fi

# 3. Configurar .env si no existe
if [[ -f .env ]]; then
  warn "Ya existe un archivo .env. Se conservarán sus valores actuales."
else
  log "Generando archivo .env..."

  DEFAULT_PG_PORT="5432"
  if [[ "$DETECTED_PG" == "host.docker.internal" ]]; then
    DEFAULT_PG_PORT="5433"
  fi

  if [[ "$NON_INTERACTIVE" == "true" ]]; then
    IN_THEME="${CLI_THEME:-${BRAND_THEME:-sos}}"
    IN_USER="${PANEL_ADMIN_USER:-admin}"
    if [[ -n "${PANEL_ADMIN_PASSWORD:-}" ]]; then
      IN_PASS="$PANEL_ADMIN_PASSWORD"
    else
      IN_PASS="$(openssl rand -base64 16 | tr -dc 'A-Za-z0-9' | head -c 16)"
      warn "Clave maestra generada automáticamente: $IN_PASS"
    fi
    IN_NET="${DOCKER_NETWORK:-$DETECTED_NET}"
    IN_PG_HOST="${PG_HOST:-$DETECTED_PG}"
    IN_PG_PORT="${PG_PORT:-$DEFAULT_PG_PORT}"
    IN_PG_USER="${PG_USER:-odoo}"
    IN_PG_PASS="${PG_PASSWORD:-odoo}"
    if [[ "${IN_THEME,,}" == "tacticaweb" || "${IN_THEME,,}" == "tactica-web" || "${IN_THEME,,}" == "tactica" ]]; then
      DEFAULT_DOM="tacticaweb.com.co"
      DEFAULT_BRAND="Táctica Web"
    else
      DEFAULT_DOM="solucionesos.com"
      DEFAULT_BRAND="Soluciones Open Source"
    fi
    IN_DOMAIN="${DEFAULT_BASE_DOMAIN:-$DEFAULT_DOM}"
    IN_PANEL_DOMAIN="${CLI_DOMAIN:-${PANEL_DOMAIN:-cloud.${IN_DOMAIN}}}"
    IN_BRAND="${BRAND_NAME:-$DEFAULT_BRAND}"
    IN_PORT="${PANEL_PORT:-8095}"
  else
    DEFAULT_THEME="${CLI_THEME:-${BRAND_THEME:-sos}}"
    read -rp "Tema de identidad visual (sos / tacticaweb) [$DEFAULT_THEME]: " IN_THEME
    IN_THEME="${IN_THEME:-$DEFAULT_THEME}"

    read -rp "Usuario administrador del panel [admin]: " IN_USER
    IN_USER="${IN_USER:-admin}"

    read -rsp "Clave maestra del panel [generar aleatoria]: " IN_PASS
    echo ""
    if [[ -z "$IN_PASS" ]]; then
      IN_PASS="$(openssl rand -base64 16 | tr -dc 'A-Za-z0-9' | head -c 16)"
      warn "Clave maestra generada automáticamente: $IN_PASS"
    fi

    read -rp "Red Docker de Odoo/PostgreSQL [$DETECTED_NET]: " IN_NET
    IN_NET="${IN_NET:-$DETECTED_NET}"

    read -rp "Host o contenedor PostgreSQL [$DETECTED_PG]: " IN_PG_HOST
    IN_PG_HOST="${IN_PG_HOST:-$DETECTED_PG}"

    if [[ "$IN_PG_HOST" == "host.docker.internal" ]]; then
      DEFAULT_PG_PORT="5433"
    else
      DEFAULT_PG_PORT="5432"
    fi
    read -rp "Puerto PostgreSQL [$DEFAULT_PG_PORT]: " IN_PG_PORT
    IN_PG_PORT="${IN_PG_PORT:-$DEFAULT_PG_PORT}"

    read -rp "Usuario PostgreSQL [odoo]: " IN_PG_USER
    IN_PG_USER="${IN_PG_USER:-odoo}"

    read -rsp "Contraseña PostgreSQL [odoo]: " IN_PG_PASS
    echo ""
    IN_PG_PASS="${IN_PG_PASS:-odoo}"

    if [[ "${IN_THEME,,}" == "tacticaweb" || "${IN_THEME,,}" == "tactica-web" || "${IN_THEME,,}" == "tactica" ]]; then
      DEFAULT_DOM="tacticaweb.com.co"
      DEFAULT_BRAND="Táctica Web"
    else
      DEFAULT_DOM="solucionesos.com"
      DEFAULT_BRAND="Soluciones Open Source"
    fi

    read -rp "Dominio base por defecto [$DEFAULT_DOM]: " IN_DOMAIN
    IN_DOMAIN="${IN_DOMAIN:-$DEFAULT_DOM}"

    DEFAULT_PANEL_DOM="${CLI_DOMAIN:-cloud.${IN_DOMAIN}}"
    read -rp "Dominio público de este panel [$DEFAULT_PANEL_DOM]: " IN_PANEL_DOMAIN
    IN_PANEL_DOMAIN="${IN_PANEL_DOMAIN:-$DEFAULT_PANEL_DOM}"

    read -rp "Nombre de marca en la interfaz [$DEFAULT_BRAND]: " IN_BRAND
    IN_BRAND="${IN_BRAND:-$DEFAULT_BRAND}"

    read -rp "Puerto local del panel [8095]: " IN_PORT
    IN_PORT="${IN_PORT:-8095}"
  fi

  SESSION_SECRET="$(openssl rand -hex 32)"
  SSO_SECRET="$(openssl rand -hex 32)"

  PROTECTED_LIST="sos_cloud_panel"
  if [[ -n "$ALL_PG_CONTAINERS" ]]; then
    PROTECTED_LIST="sos_cloud_panel,$ALL_PG_CONTAINERS"
  elif [[ "$IN_PG_HOST" != "host.docker.internal" ]]; then
    PROTECTED_LIST="sos_cloud_panel,$IN_PG_HOST"
  fi

  cat > .env <<EOF
# Generado por deploy.sh el $(date -u +"%Y-%m-%dT%H:%M:%SZ")
BRAND_THEME=$IN_THEME
PANEL_ADMIN_USER=$IN_USER
PANEL_ADMIN_PASSWORD=$IN_PASS
PANEL_SESSION_SECRET=$SESSION_SECRET
SOS_SSO_SECRET=$SSO_SECRET

DEFAULT_BASE_DOMAIN=$IN_DOMAIN
PANEL_DOMAIN=$IN_PANEL_DOMAIN
BRAND_NAME="$IN_BRAND"

PG_DISCOVERY_MODE=auto
PG_HOST=$IN_PG_HOST
PG_PORT=$IN_PG_PORT
PG_USER=$IN_PG_USER
PG_PASSWORD=$IN_PG_PASS

NGINX_SITES_PATH=/host_nginx/sites-enabled
PROTECTED_CONTAINERS=$PROTECTED_LIST

PANEL_CONTAINER_NAME=sos_cloud_panel
PANEL_BIND_IP=127.0.0.1
PANEL_PORT=$IN_PORT
DOCKER_NETWORK=$IN_NET
HOST_NGINX_SITES=/etc/nginx/sites-enabled
CROWDSEC_ENABLED=$ENABLE_CROWDSEC
EOF
  chmod 600 .env
  log "Archivo .env creado con permisos 600."
fi

# Cargar variables de .env para validaciones
set -a
# shellcheck disable=SC1091
source .env
set +a

# 4. Verificar o crear red Docker externa
DOCKER_NETWORK="${DOCKER_NETWORK:-odoo-net}"
if ! docker network inspect "$DOCKER_NETWORK" >/dev/null 2>&1; then
  if [[ "$NON_INTERACTIVE" == "true" ]]; then
    log "Creando red Docker '$DOCKER_NETWORK' automáticamente..."
    docker network create "$DOCKER_NETWORK"
  else
    warn "La red Docker '$DOCKER_NETWORK' no existe."
    read -rp "¿Desea crear la red '$DOCKER_NETWORK' ahora? [S/n]: " CREATE_NET
    if [[ -z "${CREATE_NET:-}" || "${CREATE_NET,,}" == "s" || "${CREATE_NET,,}" == "y" ]]; then
      docker network create "$DOCKER_NETWORK"
      log "Red '$DOCKER_NETWORK' creada."
    else
      err "Cree la red o ajuste DOCKER_NETWORK en .env antes de levantar el servicio."
      exit 1
    fi
  fi
fi

# 5. Levantar el servicio
if [[ "$ENABLE_CROWDSEC" == "true" || "${CROWDSEC_ENABLED:-false}" == "true" ]]; then
  log "Construyendo e iniciando sos_cloud_panel + CrowdSec..."
  $COMPOSE_CMD --profile crowdsec up -d --build
else
  log "Construyendo e iniciando sos_cloud_panel..."
  $COMPOSE_CMD up -d --build
fi

# 6. Configurar Nginx + SSL opcionalmente
TARGET_PANEL_DOMAIN="${CLI_DOMAIN:-${PANEL_DOMAIN:-}}"
if [[ -n "$TARGET_PANEL_DOMAIN" ]] && command -v nginx >/dev/null 2>&1; then
  DO_NGINX="$SETUP_NGINX"
  NGINX_AVAIL="/etc/nginx/sites-available/${TARGET_PANEL_DOMAIN}"
  NGINX_ENAB="/etc/nginx/sites-enabled/${TARGET_PANEL_DOMAIN}"

  if [[ "$DO_NGINX" != "true" && "$NON_INTERACTIVE" != "true" && ! -f "$NGINX_AVAIL" ]]; then
    echo ""
    read -rp "¿Desea configurar Nginx Reverse Proxy para '${TARGET_PANEL_DOMAIN}' ahora? [s/N]: " ANS_NGINX
    if [[ "${ANS_NGINX,,}" == "s" || "${ANS_NGINX,,}" == "y" ]]; then
      DO_NGINX=true
    fi
  fi

  if [[ "$DO_NGINX" == "true" ]]; then
    log "Generando configuración Nginx en $NGINX_AVAIL..."
    cat > "$NGINX_AVAIL" <<EOF
server {
    listen 80;
    server_name ${TARGET_PANEL_DOMAIN};

    client_max_body_size 0;
    proxy_read_timeout 600s;
    proxy_connect_timeout 60s;
    proxy_send_timeout 600s;
    proxy_buffering off;

    location / {
        proxy_pass http://${PANEL_BIND_IP:-127.0.0.1}:${PANEL_PORT:-8095};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
    ln -sf "$NGINX_AVAIL" "$NGINX_ENAB"
    if nginx -t; then
      systemctl reload nginx || service nginx reload || true
      log "Nginx configurado y recargado para ${TARGET_PANEL_DOMAIN}."
      if command -v certbot >/dev/null 2>&1; then
        if [[ -n "$CLI_SSL_EMAIL" ]]; then
          log "Solicitando certificado SSL con Certbot..."
          certbot --nginx --non-interactive --agree-tos -m "$CLI_SSL_EMAIL" -d "$TARGET_PANEL_DOMAIN" || warn "Certbot falló; verifique que el DNS apunte a este servidor."
        elif [[ "$NON_INTERACTIVE" != "true" ]]; then
          read -rp "¿Desea emitir certificado SSL (Certbot) para '${TARGET_PANEL_DOMAIN}' ahora? [s/N]: " ANS_SSL
          if [[ "${ANS_SSL,,}" == "s" || "${ANS_SSL,,}" == "y" ]]; then
            certbot --nginx -d "$TARGET_PANEL_DOMAIN" || warn "Certbot falló; verifique el registro DNS."
          fi
        fi
      fi
    else
      err "nginx -t falló. Revise $NGINX_AVAIL."
    fi
  fi
fi

# 7. Configurar SSO automáticamente en todos los contenedores Odoo activos
if [[ "$SKIP_SSO" != "true" && -x "${SCRIPT_DIR}/setup_sso.sh" ]]; then
  echo ""
  log "Configurando SSO automáticamente en los contenedores Odoo detectados..."
  "${SCRIPT_DIR}/setup_sso.sh" || warn "Algunos contenedores Odoo no pudieron configurarse automáticamente."
fi

echo ""
log "Despliegue finalizado correctamente."
echo -e "  • Panel escuchando en: ${CYAN}http://${PANEL_BIND_IP:-127.0.0.1}:${PANEL_PORT:-8095}${NC}"
if [[ -n "${TARGET_PANEL_DOMAIN:-}" ]]; then
  echo -e "  • Dominio público:     ${CYAN}https://${TARGET_PANEL_DOMAIN}${NC}"
fi
echo -e "  • Red Docker:          ${CYAN}${DOCKER_NETWORK}${NC}"
echo -e "  • Nginx de ejemplo:    ${CYAN}${SCRIPT_DIR}/nginx.example.conf${NC}"
echo ""
log "Si agregas nuevos contenedores Odoo en el futuro, ejecuta ./setup_sso.sh para habilitarles el SSO."
