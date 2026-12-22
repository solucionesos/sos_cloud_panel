"""Router FastAPI para SOS Loyalty Hub (API REST agnóstica + Panel Web Admin).

Se registra únicamente cuando la variable de entorno:
    ENABLE_SOS_LOYALTY=true
"""
import csv
import io
import re
from datetime import datetime
from decimal import Decimal
from typing import Any, Dict, Optional

from fastapi import APIRouter, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from sos_loyalty_db import get_db_cursor
from sos_loyalty_service import (
    LoyaltyError,
    authenticate_store,
    commit_order,
    dispatch_pending_webhooks,
    generate_api_key,
    generate_webhook_secret,
    get_account_summary,
    get_clearing_report,
    manual_adjust_points,
    refund_order,
    request_otp,
    verify_otp,
)

router = APIRouter()
templates = Jinja2Templates(directory="templates")

CODE_RE = re.compile(r"^[A-Z0-9_-]{2,48}$")


def _check_admin(request: Request) -> bool:
    from main import is_authenticated

    return is_authenticated(request)


def _require_admin(request: Request) -> None:
    if not _check_admin(request):
        raise HTTPException(status_code=401, detail="No autorizado")


def _handle_loyalty_error(exc: LoyaltyError) -> JSONResponse:
    return JSONResponse(
        {"ok": False, "error_code": exc.code, "message": exc.message},
        status_code=exc.status_code,
    )


def _serialize_row(row: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in row.items():
        if isinstance(v, Decimal):
            out[k] = float(v)
        elif isinstance(v, datetime):
            out[k] = v.isoformat()
        else:
            out[k] = v
    return out


# =====================================================================
# MODELOS PYDANTIC (API PÚBLICA /api/v1/loyalty)
# =====================================================================


class CustomerInfo(BaseModel):
    vat: str
    name: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None


class CommitOrderRequest(BaseModel):
    idempotency_key: str
    order_ref: Optional[str] = None
    customer: CustomerInfo
    order_total: float = Field(ge=0)
    redeem_amount: float = Field(default=0.0, ge=0)
    paid_real_money: float = Field(default=0.0, ge=0)
    otp_token: Optional[str] = None
    is_offline_sync: bool = False


class RefundOrderRequest(BaseModel):
    idempotency_key: str
    original_idempotency_key: str
    order_ref: Optional[str] = None
    refund_ratio: float = Field(default=1.0, gt=0, le=1.0)


class OtpRequestPayload(BaseModel):
    vat: str
    redeem_amount: float = Field(gt=0)


class OtpVerifyPayload(BaseModel):
    challenge_id: int
    code: str


# =====================================================================
# API PÚBLICA PARA ODOO / CLIENTES EXTERNOS (/api/v1/loyalty/*)
# =====================================================================


@router.get("/api/v1/loyalty/health")
def api_loyalty_health(x_loyalty_api_key: Optional[str] = Header(default=None)):
    try:
        ctx = authenticate_store(x_loyalty_api_key or "")
        return {
            "ok": True,
            "tenant_code": ctx["tenant_code"],
            "tenant_name": ctx["tenant_name"],
            "store_code": ctx["store_code"],
            "store_name": ctx["store_name"],
            "currency_code": ctx["currency_code"],
            "rules": {
                "earn_amount_per_point": float(ctx["earn_amount_per_point"]),
                "earn_points_unit": float(ctx["earn_points_unit"]),
                "point_monetary_value": float(ctx["point_monetary_value"]),
                "min_redeem_points": float(ctx["min_redeem_points"]),
                "max_redeem_pct_order": float(ctx["max_redeem_pct_order"]),
                "expiration_mode": ctx["expiration_mode"],
                "expiration_days": ctx["expiration_days"],
                "otp_enabled": bool(ctx["otp_enabled"]),
                "otp_threshold_amount": float(ctx["otp_threshold_amount"]),
                "vat_strip_dv": bool(ctx["vat_strip_dv"]),
            },
        }
    except LoyaltyError as exc:
        return _handle_loyalty_error(exc)


@router.get("/api/v1/loyalty/accounts/changes")
def api_loyalty_account_changes(
    since: Optional[str] = Query(default=None),
    limit: int = Query(default=500, ge=1, le=2000),
    x_loyalty_api_key: Optional[str] = Header(default=None),
):
    """Endpoint incremental para el cron de reconciliación de respaldo en cada Odoo."""
    try:
        ctx = authenticate_store(x_loyalty_api_key or "")
        point_val = Decimal(str(ctx["point_monetary_value"]))
        with get_db_cursor() as cur:
            if since:
                cur.execute(
                    """
                    SELECT vat_normalized, points_balance, updated_at
                    FROM loyalty_accounts
                    WHERE tenant_id = %s AND updated_at >= %s::timestamptz
                    ORDER BY updated_at ASC
                    LIMIT %s
                    """,
                    (ctx["tenant_id"], since, limit),
                )
            else:
                cur.execute(
                    """
                    SELECT vat_normalized, points_balance, updated_at
                    FROM loyalty_accounts
                    WHERE tenant_id = %s
                    ORDER BY updated_at DESC
                    LIMIT %s
                    """,
                    (ctx["tenant_id"], limit),
                )
            rows = cur.fetchall()
        accounts = [
            {
                "vat_normalized": r["vat_normalized"],
                "points_balance": float(r["points_balance"]),
                "monetary_value": float((Decimal(str(r["points_balance"])) * point_val).quantize(Decimal("0.01"))),
                "updated_at": r["updated_at"].isoformat() if r["updated_at"] else None,
            }
            for r in rows
        ]
        return {"ok": True, "count": len(accounts), "accounts": accounts}
    except LoyaltyError as exc:
        return _handle_loyalty_error(exc)


@router.get("/api/v1/loyalty/accounts/{vat}")
def api_loyalty_get_account(
    vat: str,
    x_loyalty_api_key: Optional[str] = Header(default=None),
):
    try:
        ctx = authenticate_store(x_loyalty_api_key or "")
        return get_account_summary(ctx, vat)
    except LoyaltyError as exc:
        return _handle_loyalty_error(exc)


@router.post("/api/v1/loyalty/otp/request")
def api_loyalty_otp_request(
    body: OtpRequestPayload,
    x_loyalty_api_key: Optional[str] = Header(default=None),
):
    try:
        ctx = authenticate_store(x_loyalty_api_key or "")
        return request_otp(ctx, body.vat, Decimal(str(body.redeem_amount)))
    except LoyaltyError as exc:
        return _handle_loyalty_error(exc)


@router.post("/api/v1/loyalty/otp/verify")
def api_loyalty_otp_verify(
    body: OtpVerifyPayload,
    x_loyalty_api_key: Optional[str] = Header(default=None),
):
    try:
        ctx = authenticate_store(x_loyalty_api_key or "")
        return verify_otp(ctx, body.challenge_id, body.code)
    except LoyaltyError as exc:
        return _handle_loyalty_error(exc)


@router.post("/api/v1/loyalty/transactions/commit")
def api_loyalty_commit(
    body: CommitOrderRequest,
    x_loyalty_api_key: Optional[str] = Header(default=None),
):
    try:
        ctx = authenticate_store(x_loyalty_api_key or "")
        return commit_order(ctx, body.model_dump())
    except LoyaltyError as exc:
        return _handle_loyalty_error(exc)


@router.post("/api/v1/loyalty/transactions/refund")
def api_loyalty_refund(
    body: RefundOrderRequest,
    x_loyalty_api_key: Optional[str] = Header(default=None),
):
    try:
        ctx = authenticate_store(x_loyalty_api_key or "")
        return refund_order(ctx, body.model_dump())
    except LoyaltyError as exc:
        return _handle_loyalty_error(exc)


# =====================================================================
# PANEL WEB DE ADMINISTRACIÓN (/loyalty y /loyalty/api/*)
# =====================================================================


@router.get("/loyalty", response_class=HTMLResponse)
def loyalty_panel_page(request: Request):
    if not _check_admin(request):
        return RedirectResponse(url="/login", status_code=302)
    return templates.TemplateResponse("loyalty.html", {"request": request})


@router.get("/loyalty/api/tenants")
def admin_list_tenants(request: Request):
    _require_admin(request)
    with get_db_cursor() as cur:
        cur.execute(
            """
            SELECT t.*,
                   (SELECT COUNT(*) FROM loyalty_stores s WHERE s.tenant_id = t.id) AS store_count,
                   (SELECT COUNT(*) FROM loyalty_accounts a WHERE a.tenant_id = t.id) AS account_count,
                   (SELECT COALESCE(SUM(a.points_balance), 0) FROM loyalty_accounts a WHERE a.tenant_id = t.id) AS total_points_outstanding
            FROM loyalty_tenants t
            ORDER BY t.id DESC
            """
        )
        rows = [_serialize_row(dict(r)) for r in cur.fetchall()]
    return {"ok": True, "tenants": rows}


@router.post("/loyalty/api/tenants")
async def admin_save_tenant(request: Request):
    _require_admin(request)
    data = await request.json()
    tenant_id = data.get("id")
    code = (data.get("code") or "").strip().upper()
    name = (data.get("name") or "").strip()
    if not CODE_RE.match(code):
        raise HTTPException(status_code=400, detail="Código inválido (use 2-48 caracteres A-Z, 0-9, _, -).")
    if not name:
        raise HTTPException(status_code=400, detail="El nombre del grupo/tenant es obligatorio.")

    fields = (
        code,
        name,
        (data.get("currency_code") or "COP").strip().upper()[:8],
        Decimal(str(data.get("earn_amount_per_point", 1000))),
        Decimal(str(data.get("earn_points_unit", 1))),
        data.get("earn_rounding_mode") if data.get("earn_rounding_mode") in ("floor", "round") else "floor",
        Decimal(str(data.get("point_monetary_value", 10))),
        Decimal(str(data.get("min_redeem_points", 100))),
        Decimal(str(data.get("max_redeem_pct_order", 100))),
        data.get("expiration_mode") if data.get("expiration_mode") in ("none", "fifo_days", "inactivity_days") else "none",
        int(data["expiration_days"]) if data.get("expiration_days") not in (None, "", 0, "0") else None,
        bool(data.get("otp_enabled", False)),
        Decimal(str(data.get("otp_threshold_amount", 0))),
        data.get("otp_channel") if data.get("otp_channel") in ("whatsapp", "sms", "email", "debug") else "whatsapp",
        bool(data.get("vat_strip_dv", False)),
        bool(data.get("active", True)),
    )

    with get_db_cursor(commit=True) as cur:
        if tenant_id:
            cur.execute(
                """
                UPDATE loyalty_tenants
                SET code=%s, name=%s, currency_code=%s,
                    earn_amount_per_point=%s, earn_points_unit=%s, earn_rounding_mode=%s,
                    point_monetary_value=%s, min_redeem_points=%s, max_redeem_pct_order=%s,
                    expiration_mode=%s, expiration_days=%s,
                    otp_enabled=%s, otp_threshold_amount=%s, otp_channel=%s,
                    vat_strip_dv=%s, active=%s, updated_at=NOW()
                WHERE id=%s
                RETURNING *
                """,
                fields + (int(tenant_id),),
            )
        else:
            cur.execute(
                """
                INSERT INTO loyalty_tenants
                    (code, name, currency_code,
                     earn_amount_per_point, earn_points_unit, earn_rounding_mode,
                     point_monetary_value, min_redeem_points, max_redeem_pct_order,
                     expiration_mode, expiration_days,
                     otp_enabled, otp_threshold_amount, otp_channel,
                     vat_strip_dv, active)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                RETURNING *
                """,
                fields,
            )
        saved = _serialize_row(dict(cur.fetchone()))
    return {"ok": True, "tenant": saved}


@router.get("/loyalty/api/stores")
def admin_list_stores(request: Request, tenant_id: Optional[int] = Query(default=None)):
    _require_admin(request)
    with get_db_cursor() as cur:
        if tenant_id:
            cur.execute(
                """
                SELECT s.id, s.tenant_id, t.code AS tenant_code, t.name AS tenant_name,
                       s.code, s.name, s.legal_entity_vat, s.odoo_db_name,
                       s.base_url, s.webhook_url, s.api_key_prefix, s.webhook_secret,
                       s.active, s.last_seen_at, s.created_at
                FROM loyalty_stores s
                JOIN loyalty_tenants t ON t.id = s.tenant_id
                WHERE s.tenant_id = %s
                ORDER BY s.id DESC
                """,
                (tenant_id,),
            )
        else:
            cur.execute(
                """
                SELECT s.id, s.tenant_id, t.code AS tenant_code, t.name AS tenant_name,
                       s.code, s.name, s.legal_entity_vat, s.odoo_db_name,
                       s.base_url, s.webhook_url, s.api_key_prefix, s.webhook_secret,
                       s.active, s.last_seen_at, s.created_at
                FROM loyalty_stores s
                JOIN loyalty_tenants t ON t.id = s.tenant_id
                ORDER BY s.id DESC
                """
            )
        rows = [_serialize_row(dict(r)) for r in cur.fetchall()]
    return {"ok": True, "stores": rows}


@router.post("/loyalty/api/stores")
async def admin_save_store(request: Request):
    _require_admin(request)
    data = await request.json()
    store_id = data.get("id")
    tenant_id = int(data["tenant_id"])
    code = (data.get("code") or "").strip().upper()
    name = (data.get("name") or "").strip()
    if not CODE_RE.match(code) or not name:
        raise HTTPException(status_code=400, detail="Código y nombre de tienda/BD son obligatorios.")

    base_url = (data.get("base_url") or "").strip().rstrip("/")
    webhook_url = (data.get("webhook_url") or "").strip()
    if not webhook_url and base_url:
        webhook_url = f"{base_url}/sos_loyalty/webhook/balance"

    raw_api_key: Optional[str] = None
    with get_db_cursor(commit=True) as cur:
        if store_id:
            cur.execute(
                """
                UPDATE loyalty_stores
                SET code=%s, name=%s, legal_entity_vat=%s, odoo_db_name=%s,
                    base_url=%s, webhook_url=%s, active=%s
                WHERE id=%s
                RETURNING id, tenant_id, code, name, legal_entity_vat, odoo_db_name,
                          base_url, webhook_url, api_key_prefix, webhook_secret, active
                """,
                (
                    code,
                    name,
                    (data.get("legal_entity_vat") or "").strip(),
                    (data.get("odoo_db_name") or "").strip(),
                    base_url,
                    webhook_url,
                    bool(data.get("active", True)),
                    int(store_id),
                ),
            )
            saved = _serialize_row(dict(cur.fetchone()))
        else:
            raw_api_key, key_hash, key_prefix = generate_api_key()
            wh_secret = generate_webhook_secret()
            cur.execute(
                """
                INSERT INTO loyalty_stores
                    (tenant_id, code, name, legal_entity_vat, odoo_db_name,
                     base_url, webhook_url, api_key_hash, api_key_prefix, webhook_secret, active)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                RETURNING id, tenant_id, code, name, legal_entity_vat, odoo_db_name,
                          base_url, webhook_url, api_key_prefix, webhook_secret, active
                """,
                (
                    tenant_id,
                    code,
                    name,
                    (data.get("legal_entity_vat") or "").strip(),
                    (data.get("odoo_db_name") or "").strip(),
                    base_url,
                    webhook_url,
                    key_hash,
                    key_prefix,
                    wh_secret,
                    bool(data.get("active", True)),
                ),
            )
            saved = _serialize_row(dict(cur.fetchone()))
    return {"ok": True, "store": saved, "raw_api_key": raw_api_key}


@router.post("/loyalty/api/stores/{store_id}/rotate-key")
def admin_rotate_store_key(request: Request, store_id: int):
    _require_admin(request)
    raw_api_key, key_hash, key_prefix = generate_api_key()
    with get_db_cursor(commit=True) as cur:
        cur.execute(
            """
            UPDATE loyalty_stores
            SET api_key_hash=%s, api_key_prefix=%s
            WHERE id=%s
            RETURNING id, code, api_key_prefix
            """,
            (key_hash, key_prefix, store_id),
        )
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Tienda no encontrada.")
    return {"ok": True, "raw_api_key": raw_api_key, "api_key_prefix": key_prefix}


@router.get("/loyalty/api/accounts")
def admin_list_accounts(
    request: Request,
    tenant_id: int = Query(...),
    q: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=500),
):
    _require_admin(request)
    like = f"%{q.strip()}%"
    with get_db_cursor() as cur:
        cur.execute(
            """
            SELECT id, tenant_id, vat_normalized, vat_raw, display_name, email, phone,
                   points_balance, total_earned, total_redeemed, last_activity_at, updated_at
            FROM loyalty_accounts
            WHERE tenant_id = %s
              AND (%s = '' OR vat_normalized ILIKE %s OR COALESCE(display_name, '') ILIKE %s)
            ORDER BY updated_at DESC
            LIMIT %s
            """,
            (tenant_id, q.strip(), like, like, limit),
        )
        rows = [_serialize_row(dict(r)) for r in cur.fetchall()]
    return {"ok": True, "accounts": rows}


@router.get("/loyalty/api/transactions")
def admin_list_transactions(
    request: Request,
    tenant_id: int = Query(...),
    vat: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=500),
):
    _require_admin(request)
    with get_db_cursor() as cur:
        cur.execute(
            """
            SELECT tx.id, tx.tx_type, tx.points_delta, tx.monetary_amount, tx.balance_after,
                   tx.order_ref, tx.note, tx.created_at,
                   a.vat_normalized, a.display_name,
                   COALESCE(s.name, 'Hub Admin') AS store_name
            FROM loyalty_transactions tx
            JOIN loyalty_accounts a ON a.id = tx.account_id
            LEFT JOIN loyalty_stores s ON s.id = tx.store_id
            WHERE tx.tenant_id = %s
              AND (%s = '' OR a.vat_normalized ILIKE %s)
            ORDER BY tx.id DESC
            LIMIT %s
            """,
            (tenant_id, vat.strip(), f"%{vat.strip()}%", limit),
        )
        rows = [_serialize_row(dict(r)) for r in cur.fetchall()]
    return {"ok": True, "transactions": rows}


@router.post("/loyalty/api/adjust")
async def admin_manual_adjust(request: Request):
    _require_admin(request)
    data = await request.json()
    try:
        res = manual_adjust_points(
            tenant_id=int(data["tenant_id"]),
            vat=str(data.get("vat") or ""),
            points_delta=Decimal(str(data.get("points_delta", 0))),
            note=str(data.get("note") or ""),
            display_name=data.get("display_name"),
        )
        return res
    except LoyaltyError as exc:
        return _handle_loyalty_error(exc)


@router.get("/loyalty/api/clearing")
def admin_clearing_report(
    request: Request,
    tenant_id: int = Query(...),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    export_csv: bool = Query(default=False),
):
    _require_admin(request)
    try:
        report = get_clearing_report(tenant_id, date_from=date_from, date_to=date_to)
    except LoyaltyError as exc:
        return _handle_loyalty_error(exc)

    if not export_csv:
        return report

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Tienda/BD",
        "Código",
        "NIT Empresa",
        "BD Odoo",
        "Puntos Emitidos Netos",
        "Valor Emitido",
        "Puntos Canjeados Netos",
        "Valor Canjeado",
        "Compensación Neta (+ Recibe / - Aporta)",
        "Transacciones",
    ])
    for r in report["rows"]:
        writer.writerow([
            r["store_name"],
            r["store_code"],
            r["legal_entity_vat"],
            r["odoo_db_name"],
            r["net_points_issued"],
            r["issued_monetary_value"],
            r["net_points_redeemed"],
            r["redeemed_monetary_value"],
            r["net_settlement"],
            r["tx_count"],
        ])
    filename = f"clearing_{report['tenant']['code']}.csv"
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/loyalty/api/webhooks")
def admin_list_webhooks(
    request: Request,
    tenant_id: Optional[int] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
):
    _require_admin(request)
    with get_db_cursor() as cur:
        if tenant_id:
            cur.execute(
                """
                SELECT o.id, o.event_type, o.status, o.attempts, o.max_attempts,
                       o.last_http_status, o.last_error, o.created_at, o.sent_at, o.next_retry_at,
                       s.code AS store_code, s.name AS store_name, s.webhook_url,
                       o.payload_json->>'vat_normalized' AS vat_normalized
                FROM loyalty_webhook_outbox o
                JOIN loyalty_stores s ON s.id = o.target_store_id
                WHERE o.tenant_id = %s
                ORDER BY o.id DESC
                LIMIT %s
                """,
                (tenant_id, limit),
            )
        else:
            cur.execute(
                """
                SELECT o.id, o.event_type, o.status, o.attempts, o.max_attempts,
                       o.last_http_status, o.last_error, o.created_at, o.sent_at, o.next_retry_at,
                       s.code AS store_code, s.name AS store_name, s.webhook_url,
                       o.payload_json->>'vat_normalized' AS vat_normalized
                FROM loyalty_webhook_outbox o
                JOIN loyalty_stores s ON s.id = o.target_store_id
                ORDER BY o.id DESC
                LIMIT %s
                """,
                (limit,),
            )
        rows = [_serialize_row(dict(r)) for r in cur.fetchall()]
    return {"ok": True, "webhooks": rows}


@router.post("/loyalty/api/webhooks/{outbox_id}/retry")
async def admin_retry_webhook(request: Request, outbox_id: int):
    _require_admin(request)
    with get_db_cursor(commit=True) as cur:
        cur.execute(
            """
            UPDATE loyalty_webhook_outbox
            SET status = 'pending', attempts = 0, next_retry_at = NOW(), last_error = NULL
            WHERE id = %s
            """,
            (outbox_id,),
        )
    sent = await dispatch_pending_webhooks(batch_size=10)
    return {"ok": True, "dispatched_now": sent}
