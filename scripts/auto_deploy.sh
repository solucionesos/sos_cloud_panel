#!/usr/bin/env bash
set -euo pipefail

# Auto-deploy seguro e idempotente para SOS Cloud Control Panel.
# Preserva intactos .env (BRAND_THEME, ENABLE_SOS_COMERCIAL_LICENSING, claves),
# data/, backups/ y los perfiles activos (ej. CrowdSec) de cada servidor.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="${1:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
BRANCH="${DEPLOY_BRANCH:-main}"

cd "$APP_DIR"

echo "============================================================"
echo "[AUTO-DEPLOY] Host: $(hostname) | Dir: ${APP_DIR}"
echo "============================================================"

if [ ! -f ".env" ]; then
    echo "[ERROR] No existe .env en ${APP_DIR}. Abortando para evitar despliegue sin configuración."
    exit 1
fi

read_env() {
    local key="$1"
    local def="${2:-}"
    local val
    val="$(grep -E "^${key}=" .env | head -n1 | cut -d= -f2- | tr -d '\r' | sed -E 's/^"(.*)"$/\1/; s/^\x27(.*)\x27$/\1/')"
    echo "${val:-$def}"
}

BRAND_THEME="$(read_env BRAND_THEME sos)"
PANEL_DOMAIN="$(read_env PANEL_DOMAIN localhost)"
PANEL_PORT="$(read_env PANEL_PORT 8095)"
PANEL_CONTAINER="$(read_env PANEL_CONTAINER_NAME sos_cloud_panel)"
SOS_LIC="$(read_env ENABLE_SOS_COMERCIAL_LICENSING false)"

echo "[INFO] Identidad preservada: BRAND_THEME=${BRAND_THEME} | DOMAIN=${PANEL_DOMAIN} | SOS_LIC=${SOS_LIC}"

# Usar docker directo si el usuario pertenece al grupo docker; de lo contrario sudo -n
DOCKER_BIN="docker"
if ! docker info >/dev/null 2>&1; then
    if sudo -n docker info >/dev/null 2>&1; then
        DOCKER_BIN="sudo -n docker"
    else
        echo "[ERROR] El usuario $(whoami) no tiene acceso a Docker ni sudo sin contraseña."
        exit 1
    fi
fi

# Verificar árbol limpio antes de hacer pull
if ! git diff --quiet || ! git diff --cached --quiet; then
    echo "[ERROR] Hay cambios locales sin commitear en ${APP_DIR}:"
    git status -s
    echo "Resuélvelos antes de desplegar automáticamente."
    exit 1
fi

echo "[STEP 1/3] Actualizando código desde origin/${BRANCH}..."
git fetch origin "$BRANCH"
git pull --ff-only origin "$BRANCH"
echo "[INFO] Commit activo: $(git log -1 --oneline)"

# Detectar si CrowdSec está activo en este servidor para mantener su perfil
COMPOSE_ARGS=()
if $DOCKER_BIN ps --format '{{.Names}}' | grep -qi "crowdsec"; then
    COMPOSE_ARGS+=(--profile crowdsec)
    echo "[INFO] Perfil CrowdSec detectado — se mantendrá activo."
fi

echo "[STEP 2/3] Reconstruyendo y reiniciando ${PANEL_CONTAINER}..."
$DOCKER_BIN compose "${COMPOSE_ARGS[@]}" up -d --build sos_cloud_panel

echo "[STEP 3/3] Verificando salud local en http://127.0.0.1:${PANEL_PORT}/login ..."
HEALTHY=0
for i in $(seq 1 20); do
    CODE="$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PANEL_PORT}/login" || true)"
    if [ "$CODE" = "200" ] || [ "$CODE" = "302" ]; then
        HEALTHY=1
        echo "[OK] Panel respondiendo HTTP ${CODE} tras ${i}s."
        break
    fi
    sleep 1
done

$DOCKER_BIN ps --filter "name=${PANEL_CONTAINER}" --format "table {{.Names}}\t{{.Status}}\t{{.Image}}"

if [ "$HEALTHY" -ne 1 ]; then
    echo "[ERROR] El panel no respondió HTTP 200/302 en 20s. Últimos logs:"
    $DOCKER_BIN logs --tail 30 "$PANEL_CONTAINER" || true
    exit 1
fi

echo "[DONE] Despliegue finalizado en ${PANEL_DOMAIN} (${BRAND_THEME})."
