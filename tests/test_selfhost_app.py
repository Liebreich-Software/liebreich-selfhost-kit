"""Unit + live loopback KoSIT integration tests for Liebreich Air-Gapped Self-Host Kit."""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
import yaml
from fastapi.testclient import TestClient

KIT_DIR = Path(__file__).resolve().parents[1]
if str(KIT_DIR) not in sys.path:
    sys.path.insert(0, str(KIT_DIR))

import selfhost_app as sh


def test_compose_and_dockerfiles_airgap_hardening() -> None:
    compose_raw = (KIT_DIR / "docker-compose.yml").read_text(encoding="utf-8")
    compose = yaml.safe_load(compose_raw)

    # Hardening invariants
    assert compose["networks"]["liebreich-airgap"]["internal"] is True
    assert "liebreich-ingress" in compose["networks"]
    assert compose["networks"]["liebreich-ingress"].get("internal") is not True

    kosit = compose["services"]["kosit"]
    api = compose["services"]["api"]

    # Bug #1 regression: KoSIT returns HTTP 405 on GET / — wget without 405 handling breaks boot forever!
    kosit_hc = " ".join(kosit["healthcheck"]["test"])
    assert "wget" not in kosit_hc, f"wget fails on KoSIT HTTP 405: {kosit_hc}"
    assert "nc -z 127.0.0.1 8796" in kosit_hc

    # Bug #2 regression: strictly self-contained build context (never context: ..)
    assert kosit["build"]["context"] == "."
    assert api["build"]["context"] == "."
    assert (KIT_DIR / ".dockerignore").is_file()
    assert (KIT_DIR / ".gitignore").is_file()
    assert (KIT_DIR / "LICENSE").is_file()

    # Bug #3 regression: kosit strictly internal + 0 host ports; api dual-homed for loopback publish
    assert kosit["networks"] == ["liebreich-airgap"]
    assert "ports" not in kosit
    assert "8796:8796" not in compose_raw
    assert set(api["networks"]) == {"liebreich-airgap", "liebreich-ingress"}
    assert api["ports"] == ["127.0.0.1:${LIEBREICH_BIND_PORT:-8080}:8080"]

    for svc in (kosit, api):
        assert svc["read_only"] is True
        assert "no-new-privileges:true" in svc["security_opt"]
        assert "ALL" in svc["cap_drop"]
        assert svc["user"] == "10001:10001"

    # Dockerfile.api COPY sources must all exist inside KIT_DIR (standalone repo!)
    df_api = (KIT_DIR / "Dockerfile.api").read_text(encoding="utf-8")
    assert "USER 10001:10001" in df_api
    assert "COPY --chown=10001:10001 engines/" in df_api
    copy_sources: list[tuple[Path, str]] = []
    for line in df_api.splitlines():
        if line.startswith("COPY "):
            parts = line.split()
            src_rel, dst_abs = parts[-2], parts[-1]
            src_path = KIT_DIR / src_rel
            assert src_path.is_file(), f"Missing standalone Dockerfile.api COPY source: {src_rel}"
            copy_sources.append((src_path, dst_abs))
    assert len(copy_sources) == 7

    df_kosit = (KIT_DIR / "Dockerfile.kosit").read_text(encoding="utf-8")
    assert "USER 10001:10001" in df_kosit

    # Simulate exact container /app layout in an isolated temp dir with `python -I`
    with tempfile.TemporaryDirectory() as tmp:
        app_root = Path(tmp) / "app"
        for src_path, dst_abs in copy_sources:
            rel = dst_abs.removeprefix("/app/")
            dst = app_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_path, dst)
        proc = subprocess.run(
            [sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {str(app_root)!r}); import selfhost_app; print('OK', selfhost_app.app.version)"],
            check=True,
            capture_output=True,
            text=True,
        )
        assert "OK 1.0.2" in proc.stdout


def test_vendored_engines_match_monorepo_if_present() -> None:
    """In the monorepo, verify vendored engines stay byte-identical to production sources."""
    repo_root = KIT_DIR.parent
    pairs = [
        ("engines/barrierpulse/__init__.py", repo_root / "barrierpulse/barrierpulse/__init__.py"),
        ("engines/barrierpulse/security.py", repo_root / "barrierpulse/barrierpulse/security.py"),
        ("engines/barrierpulse/fetcher.py", repo_root / "barrierpulse/barrierpulse/fetcher.py"),
        ("engines/erechnung_validator.py", repo_root / "liebreich-web-api/erechnung_validator.py"),
        ("engines/kosit_client.py", repo_root / "liebreich-web-api/kosit_client.py"),
        ("engines/shopify_scripttag_rescue.py", repo_root / "liebreich-web-api/shopify_scripttag_rescue.py"),
    ]
    for vendored_rel, upstream in pairs:
        if not upstream.is_file():
            continue  # Standalone public clone
        h_v = hashlib.sha256((KIT_DIR / vendored_rel).read_bytes()).hexdigest()
        h_u = hashlib.sha256(upstream.read_bytes()).hexdigest()
        assert h_v == h_u, f"Engine drift detected: {vendored_rel} != {upstream}"


def test_health_auth_middleware_401_before_422_and_docs_disabled(monkeypatch) -> None:
    monkeypatch.setenv("LIEBREICH_SELFHOST_API_KEY", "secret-ci-token-123")
    client = TestClient(sh.create_app())

    rh = client.get("/health")
    assert rh.status_code == 200
    assert rh.json()["mode"] == "air-gapped-ram-only"
    assert rh.json()["authRequired"] is True

    # Fail closed with 401 (never 200 / 422) on non-GET /health and /docs /openapi.json
    assert client.post("/health").status_code == 401
    assert client.get("/docs").status_code == 401
    assert client.get("/openapi.json").status_code == 401

    # Bug #4 red-test: malformed JSON + NO key MUST return 401 BEFORE 422!
    for path in ("/api/v1/erechnung/precheck", "/api/v1/shopify-scripttag/analyze-html"):
        r_bad = client.post(
            path,
            content=b"{not-json",
            headers={"Content-Type": "application/json"},
        )
        assert r_bad.status_code == 401, f"{path} leaked {r_bad.status_code} before auth: {r_bad.text}"

    # Wrong key also returns 401 on malformed JSON
    r_wrong = client.post(
        "/api/v1/erechnung/precheck",
        content=b"{not-json",
        headers={"Content-Type": "application/json", "X-API-Key": "wrong-key"},
    )
    assert r_wrong.status_code == 401

    # Valid Bearer token passes middleware (reaches 422 on malformed JSON, 404 on disabled /docs)
    assert client.get("/docs", headers={"Authorization": "Bearer secret-ci-token-123"}).status_code == 404
    assert client.get("/openapi.json", headers={"X-API-Key": "secret-ci-token-123"}).status_code == 404
    assert (
        client.post(
            "/api/v1/erechnung/precheck",
            content=b"{not-json",
            headers={"Content-Type": "application/json", "X-API-Key": "secret-ci-token-123"},
        ).status_code
        == 422
    )

    # Both README.md and README-SELFHOST.md align on v1.0.2 and carry 3 X-API-Key curl examples
    for doc_name in ("README.md", "README-SELFHOST.md"):
        doc_txt = (KIT_DIR / doc_name).read_text(encoding="utf-8")
        assert "v1.0.2" in doc_txt
        assert doc_txt.count('X-API-Key: ${LIEBREICH_SELFHOST_API_KEY}') == 3
    readme_main = (KIT_DIR / "README.md").read_text(encoding="utf-8")
    assert "799e64befca97d4080e03608c80b85dd5a5ecc5f4ae4f35d1116ec2855b9a7c9" in readme_main
    assert "2530cd107c414511c5d0462ec10f886910395abfca820db82e83d70bf01221a8" in readme_main
    assert (KIT_DIR / "samples" / "sample_invoice.xml").is_file()

    # Valid X-API-Key -> offline Shopify ScriptTag analysis works
    r_sh = client.post(
        "/api/v1/shopify-scripttag/analyze-html",
        headers={"X-API-Key": "secret-ci-token-123"},
        json={
            "storefrontUrl": "https://acme.myshopify.com/",
            "html": (
                '<script>Shopify.shop="acme.myshopify.com";'
                'var u=["https://connect.facebook.net/en_US/fbevents.js"];'
                "fbq('init','123456789012');</script>"
            ),
        },
    )
    assert r_sh.status_code == 200, r_sh.text
    assert r_sh.json()["isShopifyStore"] is True
    assert r_sh.json()["counts"]["trackingPixels"] >= 1
    assert "void {" not in r_sh.json()["webPixelPreviewJs"]


def test_erechnung_precheck_and_xxe_blocked(monkeypatch) -> None:
    monkeypatch.delenv("LIEBREICH_SELFHOST_API_KEY", raising=False)
    client = TestClient(sh.create_app())

    r_xxe = client.post(
        "/api/v1/erechnung/precheck",
        json={"xml": '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>'},
    )
    assert r_xxe.status_code == 400

    r_empty = client.post("/api/v1/erechnung/kosit", content=b"")
    assert r_empty.status_code == 400


def _b64u_enc(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _mint_shk_jwt(
    priv: Ed25519PrivateKey,
    *,
    plan: str = "company_490",
    iss: str = sh.LICENSE_ISSUER,
    aud: str = sh.LICENSE_AUDIENCE,
    alg: str = "EdDSA",
    nbf_offset: int = -10,
    exp_offset: int = 3600,
    seats: int = 1,
    extra_header: dict | None = None,
    extra_claims: dict | None = None,
) -> str:
    now = int(time.time())
    hdr = {"alg": alg, "typ": "JWT", "kid": "test-kid"}
    if extra_header:
        hdr.update(extra_header)
    claims = {
        "iss": iss,
        "aud": aud,
        "sub": "ops@buyer.example",
        "plan": plan,
        "iat": now + nbf_offset,
        "nbf": now + nbf_offset,
        "exp": now + exp_offset,
        "jti": "shk_test123456",
        "seats": seats,
        "product": "liebreich-selfhost-kit",
        "sku": "selfhost-company-490" if plan == "company_490" else "selfhost-agency-1490",
    }
    if extra_claims:
        claims.update(extra_claims)
    h_b64 = _b64u_enc(json.dumps(hdr, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64u_enc(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    sig = priv.sign(f"{h_b64}.{p_b64}".encode("ascii"))
    return f"{h_b64}.{p_b64}.{_b64u_enc(sig)}"


@pytest.mark.parametrize("plan", ["company_490", "agency_1490"])
def test_offline_ed25519_shk_jwt_licensed_mode(monkeypatch, plan: str) -> None:
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes_raw().hex()
    good_jwt = _mint_shk_jwt(priv, plan=plan, seats=1 if plan == "company_490" else 0)

    monkeypatch.setenv("LIEBREICH_LICENSE_PUBLIC_KEY_HEX", pub_hex)
    monkeypatch.setenv("LIEBREICH_LICENSE_JWT", good_jwt)
    monkeypatch.delenv("LIEBREICH_SELFHOST_API_KEY", raising=False)
    sample_xml = (KIT_DIR / "samples" / "sample_invoice.xml").read_text(encoding="utf-8")

    client = TestClient(sh.create_app())
    rh = client.get("/health")
    assert rh.status_code == 200
    body = rh.json()
    assert body["version"] == "1.0.2"
    assert body["licenseStatus"]["status"] == "licensed"
    assert body["licenseStatus"]["plan"] == plan
    assert body["licenseStatus"]["expiresAt"].endswith("Z")

    r_ok = client.post("/api/v1/erechnung/precheck", json={"xml": sample_xml})
    assert r_ok.status_code == 200, r_ok.text

    # Also verify valid `shk` JWT accepted via Authorization: Bearer even when API key is configured!
    monkeypatch.delenv("LIEBREICH_LICENSE_JWT", raising=False)
    monkeypatch.setenv("LIEBREICH_SELFHOST_API_KEY", "separate-ci-token")
    client_api = TestClient(sh.create_app())
    assert client_api.get("/health").json()["licenseStatus"]["status"] == "evaluation"
    r_bearer = client_api.post(
        "/api/v1/erechnung/precheck",
        headers={"Authorization": f"Bearer {good_jwt}"},
        json={"xml": sample_xml},
    )
    assert r_bearer.status_code == 200, r_bearer.text


def test_offline_ed25519_shk_jwt_rejects_invalid_tokens_fail_closed(monkeypatch) -> None:
    priv = Ed25519PrivateKey.generate()
    other_priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes_raw().hex()
    monkeypatch.setenv("LIEBREICH_LICENSE_PUBLIC_KEY_HEX", pub_hex)
    monkeypatch.delenv("LIEBREICH_SELFHOST_API_KEY", raising=False)

    valid_tok = _mint_shk_jwt(priv)
    h, p, s = valid_tok.split(".")
    # Tamper payload by changing 1 char (flip plan byte)
    tampered_claims = json.loads(base64.urlsafe_b64decode(p + "=" * ((4 - len(p) % 4) % 4)))
    tampered_claims["plan"] = "agency_1490"
    tampered_tok = f"{h}.{_b64u_enc(json.dumps(tampered_claims, separators=(',', ':')).encode())}.{s}"

    bad_cases = {
        "tampered": (tampered_tok, "signature_mismatch"),
        "wrong_signer": (_mint_shk_jwt(other_priv), "signature_mismatch"),
        "expired": (_mint_shk_jwt(priv, nbf_offset=-7200, exp_offset=-10), "expired"),
        "not_yet_valid": (_mint_shk_jwt(priv, nbf_offset=600, exp_offset=7200), "not_yet_valid"),
        "wrong_aud": (_mint_shk_jwt(priv, aud="vscode-zerosqlite"), "invalid_audience"),
        "wrong_iss": (_mint_shk_jwt(priv, iss="evil:issuer"), "invalid_issuer"),
        "wrong_plan": (_mint_shk_jwt(priv, plan="enterprise_free"), "invalid_plan"),
        "wrong_alg": (_mint_shk_jwt(priv, alg="HS256"), "invalid_alg"),
        "bool_exp": (_mint_shk_jwt(priv, extra_claims={"exp": True}), "missing_validity_window"),
    }
    for name, (tok, expected_reason) in bad_cases.items():
        res = sh.verify_license_jwt(tok, pubkey_hex=pub_hex)
        assert res["valid"] is False, f"{name} unexpectedly accepted!"
        assert res["reason"] == expected_reason, f"{name}: got {res['reason']}"

        monkeypatch.setenv("LIEBREICH_LICENSE_JWT", tok)
        client = TestClient(sh.create_app())
        rh = client.get("/health")
        assert rh.status_code == 200
        assert rh.json()["licenseStatus"]["status"] == "invalid"
        r_blocked = client.post("/api/v1/erechnung/precheck", json={"xml": "<r/>"})
        assert r_blocked.status_code == 403, f"{name}: expected 403, got {r_blocked.status_code}"

    # Tampered Bearer JWT when API key is set must return 401
    monkeypatch.delenv("LIEBREICH_LICENSE_JWT", raising=False)
    monkeypatch.setenv("LIEBREICH_SELFHOST_API_KEY", "ci-secret")
    client_api = TestClient(sh.create_app())
    assert (
        client_api.post(
            "/api/v1/erechnung/precheck",
            headers={"Authorization": f"Bearer {tampered_tok}"},
            json={"xml": "<r/>"},
        ).status_code
        == 401
    )

    # Pinned production pubkey constant matches published JWKS key
    assert sh.DEFAULT_LICENSE_PUBLIC_KEY_HEX == "617a039230d0fcbd99c468b7c9c2f96d2ca49befd45d98aceeebab697e0fe67f"
    # Malformed override fails closed
    assert sh.verify_license_jwt(valid_tok, pubkey_hex="not-hex")["valid"] is False


def test_live_kosit_loopback_validation_if_running(monkeypatch) -> None:
    """Smoke-test real local KoSIT v1.6.3 daemon (127.0.0.1:8796) — handles HTTP 405 on GET /!"""
    monkeypatch.delenv("LIEBREICH_SELFHOST_API_KEY", raising=False)
    kosit_up = False
    try:
        urllib.request.urlopen("http://127.0.0.1:8796/", timeout=2)
        kosit_up = True
    except urllib.error.HTTPError as exc:
        kosit_up = exc.code in (200, 405)
    except Exception:
        kosit_up = False
    if not kosit_up:
        return  # Daemon not present on CI machines without KoSIT

    client = TestClient(sh.create_app())
    r = client.post(
        "/api/v1/erechnung/kosit",
        headers={"Content-Type": "application/xml"},
        content=b"<Invoice><ID>TEST-1</ID></Invoice>",
    )
    # Non-EN16931 minimal XML returns 400/200 cleanly (never 500!)
    assert r.status_code in (200, 400), (r.status_code, r.text)
