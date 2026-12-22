"""Capa de persistencia PostgreSQL para SOS Loyalty Hub.

Reutiliza por defecto las variables PG_HOST, PG_PORT, PG_USER, PG_PASSWORD
de sos_cloud_panel apuntando a la base de datos dedicada LOYALTY_PG_DBNAME
(por defecto 'sos_loyalty'), o una URL completa en LOYALTY_DATABASE_URL.
"""
import logging
import os
from contextlib import contextmanager
from typing import Iterator, Optional

import psycopg2
from psycopg2 import sql
from psycopg2.extras import RealDictCursor
from psycopg2.pool import ThreadedConnectionPool

logger = logging.getLogger("sos_loyalty.db")

LOYALTY_DATABASE_URL = os.environ.get("LOYALTY_DATABASE_URL", "").strip()
PG_HOST = os.environ.get("PG_HOST", "172.17.0.1")
PG_PORT = int(os.environ.get("PG_PORT", "5433"))
PG_USER = os.environ.get("PG_USER", "odoo")
PG_PASSWORD = os.environ.get("PG_PASSWORD", "odoo")
LOYALTY_PG_DBNAME = os.environ.get("LOYALTY_PG_DBNAME", "sos_loyalty").strip() or "sos_loyalty"

_pool: Optional[ThreadedConnectionPool] = None

SCHEMA_DDL = """
-- 1. Grupos Empresariales (Tenants) y Reglas de Negocio
CREATE TABLE IF NOT EXISTS loyalty_tenants (
    id                      SERIAL PRIMARY KEY,
    code                    VARCHAR(32) NOT NULL UNIQUE,
    name                    VARCHAR(120) NOT NULL,
    currency_code           VARCHAR(8) NOT NULL DEFAULT 'COP',
    earn_amount_per_point   NUMERIC(14, 2) NOT NULL DEFAULT 1000.00,
    earn_points_unit        NUMERIC(14, 2) NOT NULL DEFAULT 1.00,
    earn_rounding_mode      VARCHAR(16) NOT NULL DEFAULT 'floor',
    point_monetary_value    NUMERIC(14, 4) NOT NULL DEFAULT 10.0000,
    min_redeem_points       NUMERIC(14, 2) NOT NULL DEFAULT 100.00,
    max_redeem_pct_order    NUMERIC(5, 2) NOT NULL DEFAULT 100.00,
    expiration_mode         VARCHAR(16) NOT NULL DEFAULT 'none',
    expiration_days         INTEGER,
    otp_enabled             BOOLEAN NOT NULL DEFAULT FALSE,
    otp_threshold_amount    NUMERIC(14, 2) NOT NULL DEFAULT 0.00,
    otp_channel             VARCHAR(16) NOT NULL DEFAULT 'whatsapp',
    vat_strip_dv            BOOLEAN NOT NULL DEFAULT FALSE,
    active                  BOOLEAN NOT NULL DEFAULT TRUE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Bases de Datos / Tiendas Conectadas por Tenant
CREATE TABLE IF NOT EXISTS loyalty_stores (
    id                  SERIAL PRIMARY KEY,
    tenant_id           INTEGER NOT NULL REFERENCES loyalty_tenants(id) ON DELETE RESTRICT,
    code                VARCHAR(48) NOT NULL,
    name                VARCHAR(120) NOT NULL,
    legal_entity_vat    VARCHAR(32),
    odoo_db_name        VARCHAR(120),
    base_url            VARCHAR(255),
    webhook_url         VARCHAR(255),
    api_key_hash        VARCHAR(64) NOT NULL UNIQUE,
    api_key_prefix      VARCHAR(12) NOT NULL,
    webhook_secret      VARCHAR(128) NOT NULL,
    active              BOOLEAN NOT NULL DEFAULT TRUE,
    last_seen_at        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, code)
);

-- 3. Cuentas de Puntos de Clientes Finales (Unificadas por Tenant + VAT)
CREATE TABLE IF NOT EXISTS loyalty_accounts (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           INTEGER NOT NULL REFERENCES loyalty_tenants(id) ON DELETE RESTRICT,
    vat_normalized      VARCHAR(32) NOT NULL,
    vat_raw             VARCHAR(64),
    display_name        VARCHAR(160),
    email               VARCHAR(160),
    phone               VARCHAR(32),
    points_balance      NUMERIC(14, 2) NOT NULL DEFAULT 0.00,
    total_earned        NUMERIC(14, 2) NOT NULL DEFAULT 0.00,
    total_redeemed      NUMERIC(14, 2) NOT NULL DEFAULT 0.00,
    last_activity_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, vat_normalized)
);
CREATE INDEX IF NOT EXISTS idx_loyalty_accounts_updated
    ON loyalty_accounts (tenant_id, updated_at);

-- 4. Ledger Inmutable de Movimientos (Auditoría y Clearing Inter-Empresa)
CREATE TABLE IF NOT EXISTS loyalty_transactions (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           INTEGER NOT NULL REFERENCES loyalty_tenants(id),
    store_id            INTEGER REFERENCES loyalty_stores(id),
    account_id          BIGINT NOT NULL REFERENCES loyalty_accounts(id),
    idempotency_key     VARCHAR(128) NOT NULL,
    tx_type             VARCHAR(24) NOT NULL,
    points_delta        NUMERIC(14, 2) NOT NULL,
    monetary_amount     NUMERIC(14, 2) NOT NULL DEFAULT 0.00,
    balance_after       NUMERIC(14, 2) NOT NULL,
    order_ref           VARCHAR(120),
    original_tx_id      BIGINT REFERENCES loyalty_transactions(id),
    note                TEXT,
    metadata_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_loyalty_tx_clearing
    ON loyalty_transactions (tenant_id, store_id, tx_type, created_at);
CREATE INDEX IF NOT EXISTS idx_loyalty_tx_account
    ON loyalty_transactions (account_id, created_at DESC);

-- 5. Lotes de Puntos (Soporte para Expiración FIFO)
CREATE TABLE IF NOT EXISTS loyalty_point_lots (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           INTEGER NOT NULL REFERENCES loyalty_tenants(id),
    account_id          BIGINT NOT NULL REFERENCES loyalty_accounts(id),
    origin_tx_id        BIGINT NOT NULL REFERENCES loyalty_transactions(id),
    points_initial      NUMERIC(14, 2) NOT NULL,
    points_remaining    NUMERIC(14, 2) NOT NULL,
    expires_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_loyalty_lots_fifo
    ON loyalty_point_lots (account_id, expires_at NULLS LAST, id)
    WHERE points_remaining > 0;

-- 6. Retos OTP (Validación Opcional de Canje)
CREATE TABLE IF NOT EXISTS loyalty_otp_challenges (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           INTEGER NOT NULL REFERENCES loyalty_tenants(id),
    store_id            INTEGER NOT NULL REFERENCES loyalty_stores(id),
    account_id          BIGINT NOT NULL REFERENCES loyalty_accounts(id),
    code_hash           VARCHAR(64) NOT NULL,
    otp_token           VARCHAR(64),
    redeem_points       NUMERIC(14, 2) NOT NULL,
    attempts            SMALLINT NOT NULL DEFAULT 0,
    max_attempts        SMALLINT NOT NULL DEFAULT 3,
    expires_at          TIMESTAMPTZ NOT NULL,
    verified_at         TIMESTAMPTZ,
    consumed_at         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_loyalty_otp_token
    ON loyalty_otp_challenges (otp_token)
    WHERE otp_token IS NOT NULL;

-- 7. Outbox Transaccional de Webhooks (Sincronización Garantizada)
CREATE TABLE IF NOT EXISTS loyalty_webhook_outbox (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           INTEGER NOT NULL REFERENCES loyalty_tenants(id),
    target_store_id     INTEGER NOT NULL REFERENCES loyalty_stores(id),
    account_id          BIGINT NOT NULL REFERENCES loyalty_accounts(id),
    event_type          VARCHAR(32) NOT NULL DEFAULT 'balance.updated',
    payload_json        JSONB NOT NULL,
    status              VARCHAR(16) NOT NULL DEFAULT 'pending',
    attempts            SMALLINT NOT NULL DEFAULT 0,
    max_attempts        SMALLINT NOT NULL DEFAULT 8,
    next_retry_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_http_status    INTEGER,
    last_error          TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    sent_at             TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_loyalty_outbox_pending
    ON loyalty_webhook_outbox (status, next_retry_at)
    WHERE status = 'pending';

-- 8. Preparación Fase 2: Usuarios Self-Service por Tenant
CREATE TABLE IF NOT EXISTS loyalty_tenant_users (
    id                  SERIAL PRIMARY KEY,
    tenant_id           INTEGER NOT NULL REFERENCES loyalty_tenants(id) ON DELETE CASCADE,
    email               VARCHAR(160) NOT NULL UNIQUE,
    password_hash       VARCHAR(255) NOT NULL,
    role                VARCHAR(24) NOT NULL DEFAULT 'viewer',
    active              BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""


def _ensure_database_exists() -> None:
    """Crea la base de datos sos_loyalty en el PostgreSQL existente si no existe."""
    if LOYALTY_DATABASE_URL:
        return
    conn = psycopg2.connect(
        host=PG_HOST,
        port=PG_PORT,
        user=PG_USER,
        password=PG_PASSWORD,
        dbname="postgres",
        connect_timeout=5,
    )
    try:
        conn.autocommit = True
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (LOYALTY_PG_DBNAME,))
            if not cur.fetchone():
                logger.info("Creando base de datos PostgreSQL '%s'...", LOYALTY_PG_DBNAME)
                cur.execute(
                    sql.SQL("CREATE DATABASE {}").format(sql.Identifier(LOYALTY_PG_DBNAME))
                )
    finally:
        conn.close()


def init_loyalty_db() -> None:
    """Inicializa la BD (si aplica), el pool de conexiones y el esquema DDL."""
    global _pool
    _ensure_database_exists()

    if _pool is None:
        if LOYALTY_DATABASE_URL:
            _pool = ThreadedConnectionPool(minconn=1, maxconn=15, dsn=LOYALTY_DATABASE_URL)
        else:
            _pool = ThreadedConnectionPool(
                minconn=1,
                maxconn=15,
                host=PG_HOST,
                port=PG_PORT,
                user=PG_USER,
                password=PG_PASSWORD,
                dbname=LOYALTY_PG_DBNAME,
                connect_timeout=5,
            )

    with get_db_cursor(commit=True) as cur:
        cur.execute(SCHEMA_DDL)
    logger.info("Esquema SOS Loyalty verificado en PostgreSQL.")


def close_loyalty_db() -> None:
    global _pool
    if _pool is not None:
        _pool.closeall()
        _pool = None


@contextmanager
def get_db_conn() -> Iterator[psycopg2.extensions.connection]:
    if _pool is None:
        init_loyalty_db()
    assert _pool is not None
    conn = _pool.getconn()
    try:
        yield conn
    except Exception:
        conn.rollback()
        raise
    finally:
        _pool.putconn(conn)


@contextmanager
def get_db_cursor(commit: bool = False) -> Iterator[RealDictCursor]:
    with get_db_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            yield cur
        if commit:
            conn.commit()
