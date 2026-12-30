"""Self-contained air-gapped FastAPI wrapper over Liebreich's RAM-only engines.

Zero disk persistence, zero outbound calls in application code (only pure RAM parsers
plus local `LIEBREICH_KOSIT_URL`), optional `LIEBREICH_SELFHOST_API_KEY` middleware gate
(runs before FastAPI body parsing so unauthenticated requests always return HTTP 401
before any 422 validation error).
"""

from __future__ import annotations

import datetime as dt
import hmac
import os
import sys
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

_HERE = Path(__file__).resolve().parent
_ENGINES = _HERE / "engines"
if (_ENGINES / "erechnung_validator.py").is_file() and str(_ENGINES) not in sys.path:
    sys.path.insert(0, str(_ENGINES))

import erechnung_validator  # noqa: E402
import kosit_client  # noqa: E402
import shopify_scripttag_rescue as ssr  # noqa: E402

MAX_RAW_BODY_BYTES = 6 * 1024 * 1024  # 6 MiB ZUGFeRD PDF cap


class ERechnungJsonRequest(BaseModel):
    xml: str = Field(..., min_length=1, max_length=2_000_000)


class ShopifyHtmlAuditRequest(BaseModel):
    storefrontUrl: str = Field(..., min_length=8, max_length=512)
    html: str = Field(..., min_length=1, max_length=4_000_000)


def _configured_api_key() -> str:
    return (os.environ.get("LIEBREICH_SELFHOST_API_KEY") or "").strip()


def _is_authorized(request: Request, configured: str) -> bool:
    provided = request.headers.get("x-api-key", "").strip()
    if not provided:
        auth = request.headers.get("authorization", "").strip()
        if auth.lower().startswith("bearer "):
            provided = auth[7:].strip()
    return bool(provided) and hmac.compare_digest(provided.encode("utf-8"), configured.encode("utf-8"))


def create_app() -> FastAPI:
    auth_at_boot = bool(_configured_api_key())
    app = FastAPI(
        title="Liebreich Air-Gapped Compliance Self-Host API",
        version="1.0.1",
        docs_url=None if auth_at_boot else "/docs",
        openapi_url=None if auth_at_boot else "/openapi.json",
        redoc_url=None,
    )

    @app.middleware("http")
    async def selfhost_auth_middleware(request: Request, call_next):
        configured = _configured_api_key()
        if configured and not (request.method == "GET" and request.url.path == "/health"):
            if not _is_authorized(request, configured):
                return JSONResponse(
                    status_code=401,
                    content={
                        "detail": "Valid LIEBREICH_SELFHOST_API_KEY required via X-API-Key or Authorization: Bearer."
                    },
                    headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
                )
        return await call_next(request)

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "mode": "air-gapped-ram-only",
            "zeroOutboundEgress": True,
            "kositUrlConfigured": bool(kosit_client.KOSIT_DAEMON_URL),
            "authRequired": bool(_configured_api_key()),
        }

    @app.post("/api/v1/erechnung/precheck")
    async def erechnung_precheck(payload: ERechnungJsonRequest) -> JSONResponse:
        try:
            report = erechnung_validator.validate_erechnung_payload(payload.xml)
        except erechnung_validator.ERechnungValidationError as exc:
            raise HTTPException(status_code=400, detail={"code": exc.code, "message": exc.message}) from None
        return JSONResponse(content=report, headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/erechnung/kosit")
    async def erechnung_kosit(request: Request) -> JSONResponse:
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_RAW_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Payload exceeds 6 MiB ZUGFeRD PDF limit.")
        chunks: list[bytes] = []
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > MAX_RAW_BODY_BYTES:
                raise HTTPException(status_code=413, detail="Payload exceeds 6 MiB ZUGFeRD PDF limit.")
            chunks.append(chunk)
        raw = b"".join(chunks)
        if not raw:
            raise HTTPException(status_code=400, detail="Empty XML/PDF payload.")
        try:
            report = await kosit_client.validate_with_kosit_daemon(raw)
        except erechnung_validator.ERechnungValidationError as exc:
            raise HTTPException(status_code=400, detail={"code": exc.code, "message": exc.message}) from None
        except kosit_client.KositDaemonError as exc:
            raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message}) from None
        return JSONResponse(content=report, headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/shopify-scripttag/analyze-html")
    async def shopify_analyze_html(payload: ShopifyHtmlAuditRequest) -> JSONResponse:
        try:
            report = ssr.analyze_storefront_html(
                payload.html,
                payload.storefrontUrl,
                today=dt.datetime.now(dt.timezone.utc).date(),
            )
        except (ssr.InvalidDomainError, ssr.SSRFBlockedError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        return JSONResponse(content=report, headers={"Cache-Control": "no-store"})

    return app


app = create_app()
