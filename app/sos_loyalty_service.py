"""Motor transaccional ACID, reglas de negocio y despachador de webhooks para SOS Loyalty."""
import asyncio
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_DOWN, ROUND_HALF_UP
from typing import Any, Dict, List, Optional, Tuple

import httpx
from psycopg2.extras import Json, RealDictCursor

from sos_loyalty_db import get_db_conn

logger = logging.getLogger("sos_loyalty.service")

ZERO = Decimal("0.00")
TWO_PLACES = Decimal("0.01")
BACKOFF_SECONDS = [5, 30, 120, 600, 1800, 7200, 21600, 43200]


class LoyaltyError(Exception):
    def __init__(self, status_code: int, code: str, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def _dec(value: Any, places: Decimal = TWO_PLACES) -> Decimal:
    if value is None:
        return ZERO
    return Decimal(str(value)).quantize(places, rounding=ROUND_HALF_UP)


def normalize_vat(vat: str, strip_dv: bool = False) -> str:
    """Normaliza un documento/NIT eliminando espacios, puntos y guiones."""
    raw = (vat or "").strip().upper()
    if not raw:
        raise LoyaltyError(400, "INVALID_VAT", "El número de identificación (VAT) es obligatorio.")
    if strip_dv and "-" in raw:
        raw = raw.split("-", 1)[0]
    cleaned = re.sub(r"[^A-Z0-9]", "", raw)
    if len(cleaned) < 4 or len(cleaned) > 32:
        raise LoyaltyError(400, "INVALID_VAT", "El número de identificación normalizado no es válido.")
    return cleaned


def hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.strip().encode("utf-8")).hexdigest()


def generate_api_key() -> Tuple[str, str, str]:
    """Retorna (raw_key, sha256_hash, prefix)."""
    raw = f"sosly_{secrets.token_urlsafe(32)}"
    return raw, hash_api_key(raw), raw[:12]


def generate_webhook_secret() -> str:
    return f"whsec_{secrets.token_hex(24)}"


def sign_webhook_payload(secret: str, timestamp: int, raw_body: bytes) -> str:
    msg = f"{timestamp}.".encode("utf-8") + raw_body
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def authenticate_store(api_key: str) -> Dict[str, Any]:
    """Autentica una tienda/BD por X-Loyalty-Api-Key y retorna tienda + tenant."""
    if not api_key or not api_key.strip():
        raise LoyaltyError(401, "MISSING_API_KEY", "Falta header X-Loyalty-Api-Key.")
    key_hash = hash_api_key(api_key)
    with get_db_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """
                SELECT s.id AS store_id, s.tenant_id, s.code AS store_code, s.name AS store_name,
                       s.odoo_db_name, s.active AS store_active, s.webhook_url,
                       t.code AS tenant_code, t.name AS tenant_name, t.currency_code,
                       t.earn_amount_per_point, t.earn_points_unit, t.earn_rounding_mode,
                       t.point_monetary_value, t.min_redeem_points, t.max_redeem_pct_order,
                       t.expiration_mode, t.expiration_days,
                       t.otp_enabled, t.otp_threshold_amount, t.otp_channel,
                       t.vat_strip_dv, t.active AS tenant_active
                FROM loyalty_stores s
                JOIN loyalty_tenants t ON t.id = s.tenant_id
                WHERE s.api_key_hash = %s
                """,
                (key_hash,),
            )
            row = cur.fetchone()
            if not row:
                raise LoyaltyError(401, "INVALID_API_KEY", "API Key inválida.")
            if not row["store_active"] or not row["tenant_active"]:
                raise LoyaltyError(403, "STORE_INACTIVE", "La tienda o el tenant están inactivos.")
            cur.execute("UPDATE loyalty_stores SET last_seen_at = NOW() WHERE id = %s", (row["store_id"],))
        conn.commit()
    return dict(row)


def _enqueue_balance_webhooks(
    cur: RealDictCursor,
    tenant_id: int,
    tenant_code: str,
    origin_store_id: Optional[int],
    origin_store_code: str,
    account_id: int,
    vat_normalized: str,
    points_balance: Decimal,
    monetary_value: Decimal,
) -> None:
    """Inserta notificaciones en loyalty_webhook_outbox para todas las demás BD activas del tenant."""
    cur.execute(
        """
        SELECT id, code, webhook_url
        FROM loyalty_stores
        WHERE tenant_id = %s
          AND active = TRUE
          AND webhook_url IS NOT NULL
          AND TRIM(webhook_url) <> ''
          AND (%s IS NULL OR id <> %s)
        """,
        (tenant_id, origin_store_id, origin_store_id),
    )
    targets = cur.fetchall()
    if not targets:
        return
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "event": "balance.updated",
        "tenant_code": tenant_code,
        "origin_store_code": origin_store_code,
        "vat_normalized": vat_normalized,
        "points_balance": float(points_balance),
        "monetary_value": float(monetary_value),
        "updated_at": now_iso,
    }
    for t in targets:
        cur.execute(
            """
            INSERT INTO loyalty_webhook_outbox
                (tenant_id, target_store_id, account_id, event_type, payload_json)
            VALUES (%s, %s, %s, 'balance.updated', %s)
            """,
            (tenant_id, t["id"], account_id, Json(payload)),
        )


def _get_or_create_locked_account(
    cur: RealDictCursor,
    tenant_id: int,
    vat_normalized: str,
    vat_raw: Optional[str] = None,
    display_name: Optional[str] = None,
    email: Optional[str] = None,
    phone: Optional[str] = None,
) -> Dict[str, Any]:
    cur.execute(
        """
        INSERT INTO loyalty_accounts (tenant_id, vat_normalized, vat_raw, display_name, email, phone)
        VALUES (%s, %s, %s, %s, %s, %s)
        ON CONFLICT (tenant_id, vat_normalized) DO NOTHING
        """,
        (tenant_id, vat_normalized, vat_raw, display_name, email, phone),
    )
    cur.execute(
        """
        SELECT *
        FROM loyalty_accounts
        WHERE tenant_id = %s AND vat_normalized = %s
        FOR UPDATE
        """,
        (tenant_id, vat_normalized),
    )
    return dict(cur.fetchone())


def _apply_lazy_inactivity_expiration(
    cur: RealDictCursor,
    ctx: Dict[str, Any],
    account: Dict[str, Any],
) -> Decimal:
    """Si el tenant usa expiración por inactividad y la cuenta superó los días, expira el saldo."""
    balance = _dec(account["points_balance"])
    if (
        ctx["expiration_mode"] == "inactivity_days"
        and ctx.get("expiration_days")
        and balance > ZERO
    ):
        cutoff = datetime.now(timezone.utc) - timedelta(days=int(ctx["expiration_days"]))
        if account["last_activity_at"] and account["last_activity_at"] < cutoff:
            idem = f"expire:inactivity:{account['id']}:{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
            cur.execute(
                """
                INSERT INTO loyalty_transactions
                    (tenant_id, store_id, account_id, idempotency_key, tx_type,
                     points_delta, monetary_amount, balance_after, note)
                VALUES (%s, NULL, %s, %s, 'expire', %s, 0.00, 0.00, %s)
                """,
                (
                    ctx["tenant_id"],
                    account["id"],
                    idem,
                    -balance,
                    f"Expiración automática por inactividad ({ctx['expiration_days']} días)",
                ),
            )
            cur.execute(
                "UPDATE loyalty_point_lots SET points_remaining = 0 WHERE account_id = %s AND points_remaining > 0",
                (account["id"],),
            )
            cur.execute(
                "UPDATE loyalty_accounts SET points_balance = 0.00, updated_at = NOW() WHERE id = %s",
                (account["id"],),
            )
            return ZERO
    return balance


def _consume_fifo_lots(cur: RealDictCursor, account_id: int, points_to_consume: Decimal) -> None:
    remaining = points_to_consume
    cur.execute(
        """
        SELECT id, points_remaining
        FROM loyalty_point_lots
        WHERE account_id = %s AND points_remaining > 0
        ORDER BY expires_at ASC NULLS LAST, id ASC
        FOR UPDATE
        """,
        (account_id,),
    )
    for lot in cur.fetchall():
        if remaining <= ZERO:
            break
        lot_rem = _dec(lot["points_remaining"])
        take = min(lot_rem, remaining)
        cur.execute(
            "UPDATE loyalty_point_lots SET points_remaining = points_remaining - %s WHERE id = %s",
            (take, lot["id"]),
        )
        remaining -= take


def _calculate_earned_points(paid_real_money: Decimal, ctx: Dict[str, Any]) -> Decimal:
    if paid_real_money <= ZERO:
        return ZERO
    denom = _dec(ctx["earn_amount_per_point"])
    if denom <= ZERO:
        return ZERO
    unit = _dec(ctx["earn_points_unit"])
    raw_points = (paid_real_money / denom) * unit
    if ctx["earn_rounding_mode"] == "floor":
        return raw_points.quantize(Decimal("1"), rounding=ROUND_DOWN).quantize(TWO_PLACES)
    return raw_points.quantize(TWO_PLACES, rounding=ROUND_HALF_UP)


def get_account_summary(ctx: Dict[str, Any], vat: str) -> Dict[str, Any]:
    vat_norm = normalize_vat(vat, strip_dv=bool(ctx["vat_strip_dv"]))
    point_val = Decimal(str(ctx["point_monetary_value"]))
    with get_db_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """
                SELECT id, vat_normalized, display_name, email, phone,
                       points_balance, total_earned, total_redeemed, last_activity_at, updated_at
                FROM loyalty_accounts
                WHERE tenant_id = %s AND vat_normalized = %s
                """,
                (ctx["tenant_id"], vat_norm),
            )
            acc = cur.fetchone()
    balance = _dec(acc["points_balance"]) if acc else ZERO
    monetary_value = (balance * point_val).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
    return {
        "ok": True,
        "exists": bool(acc),
        "tenant_code": ctx["tenant_code"],
        "currency_code": ctx["currency_code"],
        "vat_normalized": vat_norm,
        "display_name": acc["display_name"] if acc else None,
        "points_balance": float(balance),
        "monetary_value": float(monetary_value),
        "rules": {
            "earn_amount_per_point": float(ctx["earn_amount_per_point"]),
            "earn_points_unit": float(ctx["earn_points_unit"]),
            "point_monetary_value": float(ctx["point_monetary_value"]),
            "min_redeem_points": float(ctx["min_redeem_points"]),
            "max_redeem_pct_order": float(ctx["max_redeem_pct_order"]),
            "otp_enabled": bool(ctx["otp_enabled"]),
            "otp_threshold_amount": float(ctx["otp_threshold_amount"]),
            "otp_channel": ctx["otp_channel"],
        },
        "updated_at": acc["updated_at"].isoformat() if acc and acc["updated_at"] else None,
    }


def request_otp(ctx: Dict[str, Any], vat: str, redeem_amount: Decimal) -> Dict[str, Any]:
    vat_norm = normalize_vat(vat, strip_dv=bool(ctx["vat_strip_dv"]))
    point_val = Decimal(str(ctx["point_monetary_value"]))
    if point_val <= ZERO or redeem_amount <= ZERO:
        raise LoyaltyError(400, "INVALID_AMOUNT", "El monto a canjear debe ser mayor a cero.")
    points_needed = (redeem_amount / point_val).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
    code = f"{secrets.randbelow(1000000):06d}"
    code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=5)

    with get_db_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            acc = _get_or_create_locked_account(cur, ctx["tenant_id"], vat_norm, vat_raw=vat)
            if _dec(acc["points_balance"]) < points_needed:
                raise LoyaltyError(409, "INSUFFICIENT_POINTS", "Saldo de puntos insuficiente para solicitar OTP.")
            cur.execute(
                """
                INSERT INTO loyalty_otp_challenges
                    (tenant_id, store_id, account_id, code_hash, redeem_points, expires_at)
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (ctx["tenant_id"], ctx["store_id"], acc["id"], code_hash, points_needed, expires_at),
            )
            challenge_id = cur.fetchone()["id"]
        conn.commit()

    logger.info(
        "OTP generado challenge_id=%s tenant=%s vat=%s canal=%s",
        challenge_id,
        ctx["tenant_code"],
        vat_norm,
        ctx["otp_channel"],
    )
    # Nota: El envío por proveedor externo (WhatsApp/SMS/Email) se conecta vía webhook/adapter.
    return {
        "ok": True,
        "challenge_id": challenge_id,
        "channel": ctx["otp_channel"],
        "expires_at": expires_at.isoformat(),
        "dev_code_hint": code if ctx["otp_channel"] == "debug" else None,
    }


def verify_otp(ctx: Dict[str, Any], challenge_id: int, code: str) -> Dict[str, Any]:
    code_hash = hashlib.sha256((code or "").strip().encode("utf-8")).hexdigest()
    with get_db_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """
                SELECT *
                FROM loyalty_otp_challenges
                WHERE id = %s AND tenant_id = %s AND store_id = %s
                FOR UPDATE
                """,
                (challenge_id, ctx["tenant_id"], ctx["store_id"]),
            )
            ch = cur.fetchone()
            if not ch:
                raise LoyaltyError(404, "OTP_NOT_FOUND", "Reto OTP no encontrado.")
            if ch["consumed_at"]:
                raise LoyaltyError(409, "OTP_CONSUMED", "Este código OTP ya fue utilizado.")
            if ch["expires_at"] < datetime.now(timezone.utc):
                raise LoyaltyError(410, "OTP_EXPIRED", "El código OTP ha expirado.")
            if ch["attempts"] >= ch["max_attempts"]:
                raise LoyaltyError(429, "OTP_LOCKED", "Se superó el máximo de intentos del OTP.")

            if not hmac.compare_digest(ch["code_hash"], code_hash):
                cur.execute(
                    "UPDATE loyalty_otp_challenges SET attempts = attempts + 1 WHERE id = %s",
                    (ch["id"],),
                )
                conn.commit()
                raise LoyaltyError(400, "OTP_INVALID", "Código OTP incorrecto.")

            otp_token = secrets.token_urlsafe(24)
            cur.execute(
                """
                UPDATE loyalty_otp_challenges
                SET verified_at = NOW(), otp_token = %s
                WHERE id = %s
                """,
                (otp_token, ch["id"]),
            )
        conn.commit()
    return {"ok": True, "otp_token": otp_token}


def commit_order(ctx: Dict[str, Any], payload: Dict[str, Any]) -> Dict[str, Any]:
    """Ejecuta de forma atómica (ACID) el canje y/o acumulación de una orden POS."""
    idempotency_key = (payload.get("idempotency_key") or "").strip()
    if not idempotency_key:
        raise LoyaltyError(400, "MISSING_IDEMPOTENCY_KEY", "idempotency_key es obligatorio.")

    customer = payload.get("customer") or {}
    vat_raw = customer.get("vat") or ""
    vat_norm = normalize_vat(vat_raw, strip_dv=bool(ctx["vat_strip_dv"]))
    order_ref = (payload.get("order_ref") or "").strip() or idempotency_key
    order_total = _dec(payload.get("order_total", 0))
    redeem_amount = _dec(payload.get("redeem_amount", 0))
    paid_real_money = _dec(payload.get("paid_real_money", 0))
    otp_token = (payload.get("otp_token") or "").strip() or None
    is_offline_sync = bool(payload.get("is_offline_sync", False))

    if redeem_amount < ZERO or paid_real_money < ZERO or order_total < ZERO:
        raise LoyaltyError(400, "INVALID_AMOUNT", "Los montos no pueden ser negativos.")
    if is_offline_sync and redeem_amount > ZERO:
        raise LoyaltyError(409, "OFFLINE_REDEEM_FORBIDDEN", "No se permite canjear puntos en sincronización offline.")

    point_val = Decimal(str(ctx["point_monetary_value"]))
    redeem_key = f"{idempotency_key}:redeem"
    earn_key = f"{idempotency_key}:earn"

    with get_db_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            # 1. Verificación de idempotencia
            cur.execute(
                """
                SELECT id, tx_type, points_delta, balance_after, account_id
                FROM loyalty_transactions
                WHERE tenant_id = %s AND idempotency_key IN (%s, %s)
                ORDER BY id ASC
                """,
                (ctx["tenant_id"], redeem_key, earn_key),
            )
            existing = cur.fetchall()
            if existing:
                cur.execute("SELECT points_balance FROM loyalty_accounts WHERE id = %s", (existing[0]["account_id"],))
                curr_bal = _dec(cur.fetchone()["points_balance"])
                pts_redeemed = sum((-_dec(x["points_delta"]) for x in existing if x["tx_type"] == "redeem"), ZERO)
                pts_earned = sum((_dec(x["points_delta"]) for x in existing if x["tx_type"] == "earn"), ZERO)
                return {
                    "ok": True,
                    "idempotent_replay": True,
                    "vat_normalized": vat_norm,
                    "points_redeemed": float(pts_redeemed),
                    "points_earned": float(pts_earned),
                    "points_balance": float(curr_bal),
                    "monetary_value": float((curr_bal * point_val).quantize(TWO_PLACES)),
                    "transactions": [
                        {"id": x["id"], "type": x["tx_type"], "points_delta": float(x["points_delta"])}
                        for x in existing
                    ],
                }

            # 2. Bloqueo pesimista sobre la cuenta del cliente
            acc = _get_or_create_locked_account(
                cur,
                ctx["tenant_id"],
                vat_norm,
                vat_raw=vat_raw,
                display_name=customer.get("name"),
                email=customer.get("email"),
                phone=customer.get("phone"),
            )
            balance = _apply_lazy_inactivity_expiration(cur, ctx, acc)
            created_txs: List[Dict[str, Any]] = []
            points_redeemed = ZERO
            points_earned = ZERO

            # 3. Canje de puntos (si aplica)
            if redeem_amount > ZERO:
                if point_val <= ZERO:
                    raise LoyaltyError(400, "INVALID_POINT_VALUE", "El valor monetario del punto no está configurado.")
                points_redeemed = (redeem_amount / point_val).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)

                min_pts = _dec(ctx["min_redeem_points"])
                if points_redeemed < min_pts:
                    raise LoyaltyError(
                        400,
                        "BELOW_MIN_REDEEM",
                        f"El mínimo para canjear es {min_pts} puntos (intentó canjear {points_redeemed}).",
                    )

                max_pct = _dec(ctx["max_redeem_pct_order"])
                max_allowed_money = (order_total * max_pct / Decimal("100")).quantize(TWO_PLACES)
                if order_total > ZERO and redeem_amount > max_allowed_money + Decimal("0.05"):
                    raise LoyaltyError(
                        400,
                        "ABOVE_MAX_REDEEM_PCT",
                        f"El canje supera el tope máximo permitido del {max_pct}% de la orden.",
                    )

                if balance < points_redeemed:
                    raise LoyaltyError(
                        409,
                        "INSUFFICIENT_POINTS",
                        f"Saldo insuficiente: disponible {balance} pts, requerido {points_redeemed} pts.",
                    )

                # Validación OTP si está habilitado y supera el umbral
                if ctx["otp_enabled"] and redeem_amount >= _dec(ctx["otp_threshold_amount"]):
                    if not otp_token:
                        raise LoyaltyError(403, "OTP_REQUIRED", "Se requiere verificación OTP para este canje.")
                    cur.execute(
                        """
                        SELECT id FROM loyalty_otp_challenges
                        WHERE otp_token = %s AND tenant_id = %s AND store_id = %s
                          AND account_id = %s AND verified_at IS NOT NULL
                          AND consumed_at IS NULL AND expires_at >= NOW()
                        FOR UPDATE
                        """,
                        (otp_token, ctx["tenant_id"], ctx["store_id"], acc["id"]),
                    )
                    otp_row = cur.fetchone()
                    if not otp_row:
                        raise LoyaltyError(403, "OTP_INVALID_OR_EXPIRED", "Token OTP inválido o expirado.")
                    cur.execute(
                        "UPDATE loyalty_otp_challenges SET consumed_at = NOW() WHERE id = %s",
                        (otp_row["id"],),
                    )

                balance -= points_redeemed
                _consume_fifo_lots(cur, acc["id"], points_redeemed)
                cur.execute(
                    """
                    INSERT INTO loyalty_transactions
                        (tenant_id, store_id, account_id, idempotency_key, tx_type,
                         points_delta, monetary_amount, balance_after, order_ref, metadata_json)
                    VALUES (%s, %s, %s, %s, 'redeem', %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        ctx["tenant_id"],
                        ctx["store_id"],
                        acc["id"],
                        redeem_key,
                        -points_redeemed,
                        redeem_amount,
                        balance,
                        order_ref,
                        Json({"order_total": float(order_total)}),
                    ),
                )
                tx_id = cur.fetchone()["id"]
                created_txs.append({"id": tx_id, "type": "redeem", "points_delta": float(-points_redeemed)})

            # 4. Acumulación de puntos sobre dinero real pagado
            points_earned = _calculate_earned_points(paid_real_money, ctx)
            if points_earned > ZERO:
                balance += points_earned
                cur.execute(
                    """
                    INSERT INTO loyalty_transactions
                        (tenant_id, store_id, account_id, idempotency_key, tx_type,
                         points_delta, monetary_amount, balance_after, order_ref, metadata_json)
                    VALUES (%s, %s, %s, %s, 'earn', %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        ctx["tenant_id"],
                        ctx["store_id"],
                        acc["id"],
                        earn_key,
                        points_earned,
                        paid_real_money,
                        balance,
                        order_ref,
                        Json({"order_total": float(order_total), "is_offline_sync": is_offline_sync}),
                    ),
                )
                earn_tx_id = cur.fetchone()["id"]
                expires_at = None
                if ctx["expiration_mode"] == "fifo_days" and ctx.get("expiration_days"):
                    expires_at = datetime.now(timezone.utc) + timedelta(days=int(ctx["expiration_days"]))
                cur.execute(
                    """
                    INSERT INTO loyalty_point_lots
                        (tenant_id, account_id, origin_tx_id, points_initial, points_remaining, expires_at)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (ctx["tenant_id"], acc["id"], earn_tx_id, points_earned, points_earned, expires_at),
                )
                created_txs.append({"id": earn_tx_id, "type": "earn", "points_delta": float(points_earned)})

            # 5. Actualizar cuenta y encolar webhooks
            cur.execute(
                """
                UPDATE loyalty_accounts
                SET points_balance = %s,
                    total_earned = total_earned + %s,
                    total_redeemed = total_redeemed + %s,
                    display_name = COALESCE(NULLIF(%s, ''), display_name),
                    email = COALESCE(NULLIF(%s, ''), email),
                    phone = COALESCE(NULLIF(%s, ''), phone),
                    last_activity_at = NOW(),
                    updated_at = NOW()
                WHERE id = %s
                """,
                (
                    balance,
                    points_earned,
                    points_redeemed,
                    customer.get("name") or "",
                    customer.get("email") or "",
                    customer.get("phone") or "",
                    acc["id"],
                ),
            )

            monetary_val = (balance * point_val).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
            if created_txs:
                _enqueue_balance_webhooks(
                    cur=cur,
                    tenant_id=ctx["tenant_id"],
                    tenant_code=ctx["tenant_code"],
                    origin_store_id=ctx["store_id"],
                    origin_store_code=ctx["store_code"],
                    account_id=acc["id"],
                    vat_normalized=vat_norm,
                    points_balance=balance,
                    monetary_value=monetary_val,
                )
        conn.commit()

    return {
        "ok": True,
        "idempotent_replay": False,
        "vat_normalized": vat_norm,
        "points_redeemed": float(points_redeemed),
        "points_earned": float(points_earned),
        "points_balance": float(balance),
        "monetary_value": float(monetary_val),
        "transactions": created_txs,
    }


def refund_order(ctx: Dict[str, Any], payload: Dict[str, Any]) -> Dict[str, Any]:
    """Revierte automáticamente puntos ganados y reintegra puntos canjeados de una orden devuelta."""
    idempotency_key = (payload.get("idempotency_key") or "").strip()
    original_key = (payload.get("original_idempotency_key") or "").strip()
    if not idempotency_key or not original_key:
        raise LoyaltyError(400, "MISSING_KEYS", "idempotency_key y original_idempotency_key son obligatorios.")

    refund_ratio = _dec(payload.get("refund_ratio", 1.0))
    if refund_ratio <= ZERO or refund_ratio > Decimal("1.00"):
        refund_ratio = Decimal("1.00")
    order_ref = (payload.get("order_ref") or "").strip() or idempotency_key
    point_val = Decimal(str(ctx["point_monetary_value"]))

    ref_earn_key = f"{idempotency_key}:refund_earn"
    ref_redeem_key = f"{idempotency_key}:refund_redeem"

    with get_db_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            # Idempotencia
            cur.execute(
                """
                SELECT id, tx_type, points_delta, account_id
                FROM loyalty_transactions
                WHERE tenant_id = %s AND idempotency_key IN (%s, %s)
                """,
                (ctx["tenant_id"], ref_earn_key, ref_redeem_key),
            )
            existing = cur.fetchall()
            if existing:
                cur.execute("SELECT vat_normalized, points_balance FROM loyalty_accounts WHERE id = %s", (existing[0]["account_id"],))
                acc_row = cur.fetchone()
                bal = _dec(acc_row["points_balance"])
                return {
                    "ok": True,
                    "idempotent_replay": True,
                    "vat_normalized": acc_row["vat_normalized"],
                    "points_balance": float(bal),
                    "monetary_value": float((bal * point_val).quantize(TWO_PLACES)),
                    "transactions": [
                        {"id": x["id"], "type": x["tx_type"], "points_delta": float(x["points_delta"])}
                        for x in existing
                    ],
                }

            # Buscar transacciones originales
            cur.execute(
                """
                SELECT *
                FROM loyalty_transactions
                WHERE tenant_id = %s AND idempotency_key IN (%s, %s)
                ORDER BY id ASC
                """,
                (ctx["tenant_id"], f"{original_key}:earn", f"{original_key}:redeem"),
            )
            orig_txs = cur.fetchall()
            if not orig_txs:
                return {
                    "ok": True,
                    "idempotent_replay": False,
                    "message": "La orden original no registró movimientos de puntos.",
                    "transactions": [],
                }

            account_id = orig_txs[0]["account_id"]
            cur.execute("SELECT * FROM loyalty_accounts WHERE id = %s FOR UPDATE", (account_id,))
            acc = dict(cur.fetchone())
            balance = _dec(acc["points_balance"])
            created_txs: List[Dict[str, Any]] = []
            delta_earned = ZERO
            delta_redeemed = ZERO

            for otx in orig_txs:
                if otx["tx_type"] == "earn":
                    pts_to_reverse = (_dec(otx["points_delta"]) * refund_ratio).quantize(TWO_PLACES)
                    money_rev = (_dec(otx["monetary_amount"]) * refund_ratio).quantize(TWO_PLACES)
                    if pts_to_reverse > ZERO:
                        balance -= pts_to_reverse
                        delta_earned -= pts_to_reverse
                        _consume_fifo_lots(cur, account_id, pts_to_reverse)
                        cur.execute(
                            """
                            INSERT INTO loyalty_transactions
                                (tenant_id, store_id, account_id, idempotency_key, tx_type,
                                 points_delta, monetary_amount, balance_after, order_ref, original_tx_id, note)
                            VALUES (%s, %s, %s, %s, 'refund_earn', %s, %s, %s, %s, %s, 'Reversión por devolución POS')
                            RETURNING id
                            """,
                            (
                                ctx["tenant_id"],
                                ctx["store_id"],
                                account_id,
                                ref_earn_key,
                                -pts_to_reverse,
                                -money_rev,
                                balance,
                                order_ref,
                                otx["id"],
                            ),
                        )
                        created_txs.append({
                            "id": cur.fetchone()["id"],
                            "type": "refund_earn",
                            "points_delta": float(-pts_to_reverse),
                        })

                elif otx["tx_type"] == "redeem":
                    pts_to_restore = (abs(_dec(otx["points_delta"])) * refund_ratio).quantize(TWO_PLACES)
                    money_rest = (_dec(otx["monetary_amount"]) * refund_ratio).quantize(TWO_PLACES)
                    if pts_to_restore > ZERO:
                        balance += pts_to_restore
                        delta_redeemed -= pts_to_restore
                        cur.execute(
                            """
                            INSERT INTO loyalty_transactions
                                (tenant_id, store_id, account_id, idempotency_key, tx_type,
                                 points_delta, monetary_amount, balance_after, order_ref, original_tx_id, note)
                            VALUES (%s, %s, %s, %s, 'refund_redeem', %s, %s, %s, %s, %s, 'Reintegro de puntos canjeados por devolución POS')
                            RETURNING id
                            """,
                            (
                                ctx["tenant_id"],
                                ctx["store_id"],
                                account_id,
                                ref_redeem_key,
                                pts_to_restore,
                                -money_rest,
                                balance,
                                order_ref,
                                otx["id"],
                            ),
                        )
                        tx_id = cur.fetchone()["id"]
                        expires_at = None
                        if ctx["expiration_mode"] == "fifo_days" and ctx.get("expiration_days"):
                            expires_at = datetime.now(timezone.utc) + timedelta(days=int(ctx["expiration_days"]))
                        cur.execute(
                            """
                            INSERT INTO loyalty_point_lots
                                (tenant_id, account_id, origin_tx_id, points_initial, points_remaining, expires_at)
                            VALUES (%s, %s, %s, %s, %s, %s)
                            """,
                            (ctx["tenant_id"], account_id, tx_id, pts_to_restore, pts_to_restore, expires_at),
                        )
                        created_txs.append({
                            "id": tx_id,
                            "type": "refund_redeem",
                            "points_delta": float(pts_to_restore),
                        })

            cur.execute(
                """
                UPDATE loyalty_accounts
                SET points_balance = %s,
                    total_earned = GREATEST(0, total_earned + %s),
                    total_redeemed = GREATEST(0, total_redeemed + %s),
                    last_activity_at = NOW(),
                    updated_at = NOW()
                WHERE id = %s
                """,
                (balance, delta_earned, delta_redeemed, account_id),
            )

            monetary_val = (balance * point_val).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
            if created_txs:
                _enqueue_balance_webhooks(
                    cur=cur,
                    tenant_id=ctx["tenant_id"],
                    tenant_code=ctx["tenant_code"],
                    origin_store_id=ctx["store_id"],
                    origin_store_code=ctx["store_code"],
                    account_id=account_id,
                    vat_normalized=acc["vat_normalized"],
                    points_balance=balance,
                    monetary_value=monetary_val,
                )
        conn.commit()

    return {
        "ok": True,
        "idempotent_replay": False,
        "vat_normalized": acc["vat_normalized"],
        "points_balance": float(balance),
        "monetary_value": float(monetary_val),
        "transactions": created_txs,
    }


def manual_adjust_points(
    tenant_id: int,
    vat: str,
    points_delta: Decimal,
    note: str,
    display_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Ajuste manual de puntos desde el Panel Web de Administración."""
    delta = _dec(points_delta)
    if delta == ZERO:
        raise LoyaltyError(400, "ZERO_DELTA", "El ajuste de puntos no puede ser cero.")

    with get_db_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT * FROM loyalty_tenants WHERE id = %s", (tenant_id,))
            tenant = cur.fetchone()
            if not tenant:
                raise LoyaltyError(404, "TENANT_NOT_FOUND", "Tenant no encontrado.")

            vat_norm = normalize_vat(vat, strip_dv=bool(tenant["vat_strip_dv"]))
            acc = _get_or_create_locked_account(cur, tenant_id, vat_norm, vat_raw=vat, display_name=display_name)
            balance = _dec(acc["points_balance"]) + delta
            idem = f"manual:{tenant_id}:{vat_norm}:{int(time.time() * 1000)}:{secrets.token_hex(4)}"

            cur.execute(
                """
                INSERT INTO loyalty_transactions
                    (tenant_id, store_id, account_id, idempotency_key, tx_type,
                     points_delta, monetary_amount, balance_after, order_ref, note)
                VALUES (%s, NULL, %s, %s, 'manual_adjust', %s, 0.00, %s, 'PANEL-ADMIN', %s)
                RETURNING id
                """,
                (tenant_id, acc["id"], idem, delta, balance, note or "Ajuste manual desde panel"),
            )
            tx_id = cur.fetchone()["id"]
            if delta > ZERO:
                expires_at = None
                if tenant["expiration_mode"] == "fifo_days" and tenant.get("expiration_days"):
                    expires_at = datetime.now(timezone.utc) + timedelta(days=int(tenant["expiration_days"]))
                cur.execute(
                    """
                    INSERT INTO loyalty_point_lots
                        (tenant_id, account_id, origin_tx_id, points_initial, points_remaining, expires_at)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (tenant_id, acc["id"], tx_id, delta, delta, expires_at),
                )
            else:
                _consume_fifo_lots(cur, acc["id"], abs(delta))

            cur.execute(
                """
                UPDATE loyalty_accounts
                SET points_balance = %s,
                    last_activity_at = NOW(),
                    updated_at = NOW()
                WHERE id = %s
                """,
                (balance, acc["id"]),
            )
            point_val = Decimal(str(tenant["point_monetary_value"]))
            monetary_val = (balance * point_val).quantize(TWO_PLACES)
            _enqueue_balance_webhooks(
                cur=cur,
                tenant_id=tenant_id,
                tenant_code=tenant["code"],
                origin_store_id=None,
                origin_store_code="HUB_ADMIN",
                account_id=acc["id"],
                vat_normalized=vat_norm,
                points_balance=balance,
                monetary_value=monetary_val,
            )
        conn.commit()
    return {"ok": True, "vat_normalized": vat_norm, "points_balance": float(balance), "tx_id": tx_id}


def get_clearing_report(
    tenant_id: int,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
) -> Dict[str, Any]:
    """Calcula el reporte de compensación inter-empresa (Clearing) por tienda/BD."""
    with get_db_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT * FROM loyalty_tenants WHERE id = %s", (tenant_id,))
            tenant = cur.fetchone()
            if not tenant:
                raise LoyaltyError(404, "TENANT_NOT_FOUND", "Tenant no encontrado.")
            point_val = Decimal(str(tenant["point_monetary_value"]))

            params: List[Any] = [tenant_id]
            date_clause = ""
            if date_from:
                date_clause += " AND tx.created_at >= %s::timestamptz"
                params.append(f"{date_from}T00:00:00Z")
            if date_to:
                date_clause += " AND tx.created_at <= %s::timestamptz"
                params.append(f"{date_to}T23:59:59Z")

            cur.execute(
                f"""
                SELECT s.id AS store_id,
                       s.code AS store_code,
                       s.name AS store_name,
                       s.legal_entity_vat,
                       s.odoo_db_name,
                       COALESCE(SUM(CASE WHEN tx.tx_type IN ('earn', 'refund_earn') THEN tx.points_delta ELSE 0 END), 0) AS net_points_issued,
                       COALESCE(SUM(CASE WHEN tx.tx_type IN ('redeem', 'refund_redeem') THEN -tx.points_delta ELSE 0 END), 0) AS net_points_redeemed,
                       COALESCE(SUM(CASE WHEN tx.tx_type IN ('redeem', 'refund_redeem') THEN tx.monetary_amount ELSE 0 END), 0) AS net_money_redeemed,
                       COUNT(tx.id) AS tx_count
                FROM loyalty_stores s
                LEFT JOIN loyalty_transactions tx
                       ON tx.store_id = s.id AND tx.tenant_id = s.tenant_id {date_clause}
                WHERE s.tenant_id = %s
                GROUP BY s.id, s.code, s.name, s.legal_entity_vat, s.odoo_db_name
                ORDER BY s.name ASC
                """,
                params[1:] + [tenant_id],
            )
            rows = []
            for r in cur.fetchall():
                issued_pts = _dec(r["net_points_issued"])
                redeemed_pts = _dec(r["net_points_redeemed"])
                issued_money = (issued_pts * point_val).quantize(TWO_PLACES)
                redeemed_money = (redeemed_pts * point_val).quantize(TWO_PLACES)
                # Positivo = la tienda canjeó más de lo que emitió (la red le debe compensar)
                # Negativo = la tienda emitió más de lo que canjeó (debe aportar al fondo)
                net_settlement = (redeemed_money - issued_money).quantize(TWO_PLACES)
                rows.append({
                    "store_id": r["store_id"],
                    "store_code": r["store_code"],
                    "store_name": r["store_name"],
                    "legal_entity_vat": r["legal_entity_vat"] or "",
                    "odoo_db_name": r["odoo_db_name"] or "",
                    "net_points_issued": float(issued_pts),
                    "issued_monetary_value": float(issued_money),
                    "net_points_redeemed": float(redeemed_pts),
                    "redeemed_monetary_value": float(redeemed_money),
                    "net_settlement": float(net_settlement),
                    "tx_count": int(r["tx_count"]),
                })
    return {
        "ok": True,
        "tenant": {
            "id": tenant["id"],
            "code": tenant["code"],
            "name": tenant["name"],
            "currency_code": tenant["currency_code"],
            "point_monetary_value": float(point_val),
        },
        "rows": rows,
    }


def run_fifo_expiration_job() -> int:
    """Expira lotes FIFO vencidos y notifica vía outbox a las tiendas del tenant."""
    expired_accounts = 0
    with get_db_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """
                SELECT DISTINCT l.account_id, l.tenant_id
                FROM loyalty_point_lots l
                JOIN loyalty_tenants t ON t.id = l.tenant_id
                WHERE t.expiration_mode = 'fifo_days'
                  AND l.points_remaining > 0
                  AND l.expires_at IS NOT NULL
                  AND l.expires_at <= NOW()
                LIMIT 200
                """
            )
            candidates = cur.fetchall()
            for c in candidates:
                cur.execute("SELECT * FROM loyalty_accounts WHERE id = %s FOR UPDATE", (c["account_id"],))
                acc = cur.fetchone()
                cur.execute("SELECT * FROM loyalty_tenants WHERE id = %s", (c["tenant_id"],))
                tenant = cur.fetchone()
                cur.execute(
                    """
                    SELECT id, points_remaining
                    FROM loyalty_point_lots
                    WHERE account_id = %s AND points_remaining > 0
                      AND expires_at IS NOT NULL AND expires_at <= NOW()
                    FOR UPDATE
                    """,
                    (acc["id"],),
                )
                lots = cur.fetchall()
                total_exp = sum((_dec(x["points_remaining"]) for x in lots), ZERO)
                if total_exp <= ZERO:
                    continue
                new_bal = max(ZERO, _dec(acc["points_balance"]) - total_exp)
                idem = f"expire:fifo:{acc['id']}:{datetime.now(timezone.utc).strftime('%Y%m%d%H')}"
                cur.execute(
                    """
                    INSERT INTO loyalty_transactions
                        (tenant_id, store_id, account_id, idempotency_key, tx_type,
                         points_delta, monetary_amount, balance_after, note)
                    VALUES (%s, NULL, %s, %s, 'expire', %s, 0.00, %s, 'Expiración automática de lotes FIFO')
                    ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
                    """,
                    (tenant["id"], acc["id"], idem, -total_exp, new_bal),
                )
                cur.execute(
                    "UPDATE loyalty_point_lots SET points_remaining = 0 WHERE id = ANY(%s)",
                    ([x["id"] for x in lots],),
                )
                cur.execute(
                    "UPDATE loyalty_accounts SET points_balance = %s, updated_at = NOW() WHERE id = %s",
                    (new_bal, acc["id"]),
                )
                point_val = Decimal(str(tenant["point_monetary_value"]))
                _enqueue_balance_webhooks(
                    cur=cur,
                    tenant_id=tenant["id"],
                    tenant_code=tenant["code"],
                    origin_store_id=None,
                    origin_store_code="HUB_EXPIRATION",
                    account_id=acc["id"],
                    vat_normalized=acc["vat_normalized"],
                    points_balance=new_bal,
                    monetary_value=(new_bal * point_val).quantize(TWO_PLACES),
                )
                expired_accounts += 1
        conn.commit()
    return expired_accounts


async def dispatch_pending_webhooks(batch_size: int = 25) -> int:
    """Despacha webhooks pendientes de loyalty_webhook_outbox con firma HMAC y backoff."""
    items: List[Dict[str, Any]] = []
    with get_db_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """
                SELECT o.id, o.payload_json, o.attempts, o.max_attempts,
                       s.webhook_url, s.webhook_secret
                FROM loyalty_webhook_outbox o
                JOIN loyalty_stores s ON s.id = o.target_store_id
                WHERE o.status = 'pending'
                  AND o.next_retry_at <= NOW()
                  AND s.active = TRUE
                ORDER BY o.id ASC
                LIMIT %s
                """,
                (batch_size,),
            )
            items = [dict(r) for r in cur.fetchall()]

    if not items:
        return 0

    sent_count = 0
    async with httpx.AsyncClient(timeout=8.0) as client:
        for item in items:
            raw_body = json.dumps(item["payload_json"], separators=(",", ":")).encode("utf-8")
            ts = int(time.time())
            sig = sign_webhook_payload(item["webhook_secret"], ts, raw_body)
            headers = {
                "Content-Type": "application/json",
                "X-Loyalty-Timestamp": str(ts),
                "X-Loyalty-Signature": sig,
            }
            status_code: Optional[int] = None
            err_msg: Optional[str] = None
            ok = False
            try:
                resp = await client.post(item["webhook_url"], content=raw_body, headers=headers)
                status_code = resp.status_code
                ok = 200 <= resp.status_code < 300
                if not ok:
                    err_msg = resp.text[:400]
            except Exception as exc:
                err_msg = str(exc)[:400]

            with get_db_conn() as conn:
                with conn.cursor() as cur:
                    if ok:
                        cur.execute(
                            """
                            UPDATE loyalty_webhook_outbox
                            SET status = 'sent', attempts = attempts + 1,
                                last_http_status = %s, last_error = NULL, sent_at = NOW()
                            WHERE id = %s
                            """,
                            (status_code, item["id"]),
                        )
                        sent_count += 1
                    else:
                        new_attempts = int(item["attempts"]) + 1
                        if new_attempts >= int(item["max_attempts"]):
                            cur.execute(
                                """
                                UPDATE loyalty_webhook_outbox
                                SET status = 'dead', attempts = %s,
                                    last_http_status = %s, last_error = %s
                                WHERE id = %s
                                """,
                                (new_attempts, status_code, err_msg, item["id"]),
                            )
                        else:
                            delay = BACKOFF_SECONDS[min(new_attempts - 1, len(BACKOFF_SECONDS) - 1)]
                            cur.execute(
                                """
                                UPDATE loyalty_webhook_outbox
                                SET attempts = %s,
                                    next_retry_at = NOW() + (%s || ' seconds')::interval,
                                    last_http_status = %s,
                                    last_error = %s
                                WHERE id = %s
                                """,
                                (new_attempts, str(delay), status_code, err_msg, item["id"]),
                            )
                conn.commit()
    return sent_count


async def loyalty_background_worker(stop_event: asyncio.Event) -> None:
    """Bucle asíncrono ligero para despachar webhooks cada 5s y expirar lotes cada hora."""
    last_exp_check = 0.0
    while not stop_event.is_set():
        try:
            await dispatch_pending_webhooks()
            now_ts = time.time()
            if now_ts - last_exp_check >= 3600:
                await asyncio.to_thread(run_fifo_expiration_job)
                last_exp_check = now_ts
        except Exception as exc:
            logger.warning("Error en worker SOS Loyalty: %s", exc)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=5.0)
        except asyncio.TimeoutError:
            pass
