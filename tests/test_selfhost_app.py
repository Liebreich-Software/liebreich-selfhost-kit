"""Unit + live loopback KoSIT integration tests for Liebreich Air-Gapped Self-Host Kit."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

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
        assert "OK 1.0.1" in proc.stdout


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

    # README curl example #3 must include X-API-Key header
    readme = (KIT_DIR / "README-SELFHOST.md").read_text(encoding="utf-8")
    assert readme.count('X-API-Key: ${LIEBREICH_SELFHOST_API_KEY}') == 3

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
