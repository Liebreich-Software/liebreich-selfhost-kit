"""Self-contained air-gapped FastAPI wrapper over Liebreich's RAM-only engines.

Zero disk persistence, zero outbound calls in application code (only pure RAM parsers
plus local `LIEBREICH_KOSIT_URL`), optional `LIEBREICH_SELFHOST_API_KEY` middleware gate
(runs before FastAPI body parsing so unauthenticated requests always return HTTP 401
before any 422 validation error).
"""

from __future__ import annotations

import base64
import datetime as dt
import hmac
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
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

APP_VERSION = "1.0.2"
MAX_RAW_BODY_BYTES = 6 * 1024 * 1024  # 6 MiB ZUGFeRD PDF cap

# Official Liebreich Software Ed25519 public verification key (not a secret).
# Matches https://liebreichsoftware.com/.well-known/jwks.json (`lb-ed25519-50b16adf70182856`).
DEFAULT_LICENSE_PUBLIC_KEY_HEX = "617a039230d0fcbd99c468b7c9c2f96d2ca49befd45d98aceeebab697e0fe67f"
LICENSE_ISSUER = "liebreich-software:liebreich-selfhost-kit"
LICENSE_AUDIENCE = "docker-selfhost-kit"
ALLOWED_LICENSE_PLANS = frozenset({"company_490", "agency_1490"})
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_B64U_RE = re.compile(r"^[A-Za-z0-9_-]+$")


class ERechnungJsonRequest(BaseModel):
    xml: str = Field(..., min_length=1, max_length=2_000_000)


class ShopifyHtmlAuditRequest(BaseModel):
    storefrontUrl: str = Field(..., min_length=8, max_length=512)
    html: str = Field(..., min_length=1, max_length=4_000_000)


def _configured_api_key() -> str:
    return (os.environ.get("LIEBREICH_SELFHOST_API_KEY") or "").strip()


def _configured_license_jwt() -> str:
    return (os.environ.get("LIEBREICH_LICENSE_JWT") or "").strip()


def _configured_license_pubkey_hex() -> str:
    override = os.environ.get("LIEBREICH_LICENSE_PUBLIC_KEY_HEX")
    if override is not None and override.strip() != "":
        return override.strip().lower()
    return DEFAULT_LICENSE_PUBLIC_KEY_HEX


def _b64u_decode_strict(segment: str) -> bytes | None:
    if not segment or not _B64U_RE.match(segment):
        return None
    pad = "=" * ((4 - len(segment) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode((segment + pad).encode("ascii"))
    except Exception:
        return None
    reencoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if reencoded != segment:
        return None
    return raw


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def verify_license_jwt(
    token: str,
    *,
    pubkey_hex: str | None = None,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Verify an offline Liebreich Ed25519 (`EdDSA`) self-host license JWT (`shk`).

    Fails closed on any malformed header/claim/signature, non-EdDSA algorithm,
    wrong issuer/audience/plan, or `nbf > now` / `now >= exp`.
    """
    tok = (token or "").strip()
    if not tok:
        return {"valid": False, "status": "evaluation", "plan": None, "expiresAt": None, "reason": "not_configured"}
    if len(tok) > 8192:
        return {"valid": False, "status": "invalid", "plan": None, "expiresAt": None, "reason": "token_too_long"}

    resolved_hex = (pubkey_hex if pubkey_hex is not None else _configured_license_pubkey_hex()).strip().lower()
    if not _HEX64_RE.match(resolved_hex):
        return {"valid": False, "status": "invalid", "plan": None, "expiresAt": None, "reason": "invalid_public_key"}

    parts = tok.split(".")
    if len(parts) != 3:
        return {"valid": False, "status": "invalid", "plan": None, "expiresAt": None, "reason": "invalid_format"}

    h_b64, p_b64, s_b64 = parts
    hdr_raw = _b64u_decode_strict(h_b64)
    pay_raw = _b64u_decode_strict(p_b64)
    sig_raw = _b64u_decode_strict(s_b64)
    if hdr_raw is None or pay_raw is None or sig_raw is None or len(sig_raw) != 64:
        return {"valid": False, "status": "invalid", "plan": None, "expiresAt": None, "reason": "invalid_encoding"}

    try:
        header = json.loads(hdr_raw.decode("utf-8"))
        claims = json.loads(pay_raw.decode("utf-8"))
    except Exception:
        return {"valid": False, "status": "invalid", "plan": None, "expiresAt": None, "reason": "invalid_json"}

    if not isinstance(header, dict) or not isinstance(claims, dict):
        return {"valid": False, "status": "invalid", "plan": None, "expiresAt": None, "reason": "invalid_json"}

    if header.get("alg") != "EdDSA" or header.get("typ", "JWT") != "JWT":
        return {"valid": False, "status": "invalid", "plan": None, "expiresAt": None, "reason": "invalid_alg"}

    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(resolved_hex))
        pub.verify(sig_raw, f"{h_b64}.{p_b64}".encode("ascii"))
    except (InvalidSignature, ValueError):
        return {"valid": False, "status": "invalid", "plan": None, "expiresAt": None, "reason": "signature_mismatch"}

    if claims.get("iss") != LICENSE_ISSUER:
        return {"valid": False, "status": "invalid", "plan": None, "expiresAt": None, "reason": "invalid_issuer"}
    if claims.get("aud") != LICENSE_AUDIENCE:
        return {"valid": False, "status": "invalid", "plan": None, "expiresAt": None, "reason": "invalid_audience"}

    plan = claims.get("plan")
    if not isinstance(plan, str) or plan not in ALLOWED_LICENSE_PLANS:
        return {"valid": False, "status": "invalid", "plan": None, "expiresAt": None, "reason": "invalid_plan"}

    now = int(now_ts if now_ts is not None else time.time())
    exp = claims.get("exp")
    nbf = claims.get("nbf")
    iat = claims.get("iat")
    if not _is_strict_int(exp) or not _is_strict_int(nbf):
        return {"valid": False, "status": "invalid", "plan": None, "expiresAt": None, "reason": "missing_validity_window"}
    if iat is not None and (not _is_strict_int(iat) or iat > exp):
        return {"valid": False, "status": "invalid", "plan": None, "expiresAt": None, "reason": "invalid_iat"}
    if nbf > now:
        return {"valid": False, "status": "invalid", "plan": None, "expiresAt": None, "reason": "not_yet_valid"}
    if now >= exp:
        return {"valid": False, "status": "invalid", "plan": None, "expiresAt": None, "reason": "expired"}

    exp_iso = dt.datetime.fromtimestamp(exp, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "valid": True,
        "status": "licensed",
        "plan": plan,
        "expiresAt": exp_iso,
        "seats": claims.get("seats") if _is_strict_int(claims.get("seats")) else None,
        "kid": header.get("kid") if isinstance(header.get("kid"), str) else None,
        "reason": "ok",
    }


def _evaluate_env_license() -> dict[str, Any]:
    return verify_license_jwt(_configured_license_jwt())


def _extract_request_token(request: Request) -> str:
    provided = request.headers.get("x-api-key", "").strip()
    if not provided:
        auth = request.headers.get("authorization", "").strip()
        if auth.lower().startswith("bearer "):
            provided = auth[7:].strip()
    return provided


def _is_authorized(request: Request, configured: str) -> bool:
    provided = _extract_request_token(request)
    if not provided:
        return False
    if configured and hmac.compare_digest(provided.encode("utf-8"), configured.encode("utf-8")):
        return True
    # Also accept a cryptographically valid paid `shk` Ed25519 JWT directly in X-API-Key / Bearer.
    return verify_license_jwt(provided)["valid"]


def create_app() -> FastAPI:
    auth_at_boot = bool(_configured_api_key())
    app = FastAPI(
        title="Liebreich Air-Gapped Compliance Self-Host API",
        version=APP_VERSION,
        docs_url=None if auth_at_boot else "/docs",
        openapi_url=None if auth_at_boot else "/openapi.json",
        redoc_url=None,
    )

    @app.middleware("http")
    async def selfhost_auth_middleware(request: Request, call_next):
        is_health = request.method == "GET" and request.url.path == "/health"
        if not is_health:
            env_lic = _evaluate_env_license()
            # Fail closed if an operator configured LIEBREICH_LICENSE_JWT and it is invalid/expired/tampered.
            if env_lic["status"] == "invalid":
                return JSONResponse(
                    status_code=403,
                    content={"detail": f"Invalid LIEBREICH_LICENSE_JWT ({env_lic['reason']})."},
                    headers={"Cache-Control": "no-store"},
                )
            configured = _configured_api_key()
            if configured:
                if not _is_authorized(request, configured):
                    return JSONResponse(
                        status_code=401,
                        content={
                            "detail": "Valid LIEBREICH_SELFHOST_API_KEY or Liebreich Ed25519 shk JWT required via X-API-Key or Authorization: Bearer."
                        },
                        headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
                    )
            else:
                req_tok = _extract_request_token(request)
                # If a caller explicitly presents a JWT-shaped credential without an API key configured, verify fail-closed.
                if req_tok and req_tok.count(".") == 2:
                    tok_lic = verify_license_jwt(req_tok)
                    if not tok_lic["valid"]:
                        return JSONResponse(
                            status_code=401,
                            content={"detail": f"Invalid Liebreich Ed25519 shk JWT ({tok_lic['reason']})."},
                            headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
                        )
        return await call_next(request)

    @app.get("/health")
    async def health() -> dict[str, Any]:
        env_lic = _evaluate_env_license()
        return {
            "status": "ok",
            "version": APP_VERSION,
            "mode": "air-gapped-ram-only",
            "zeroOutboundEgress": True,
            "kositUrlConfigured": bool(kosit_client.KOSIT_DAEMON_URL),
            "authRequired": bool(_configured_api_key()),
            "licenseStatus": {
                "status": env_lic["status"],
                "plan": env_lic["plan"],
                "expiresAt": env_lic["expiresAt"],
                "reason": env_lic["reason"],
            },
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
