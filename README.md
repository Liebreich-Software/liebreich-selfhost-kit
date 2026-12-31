# Liebreich Air-Gapped Compliance Self-Host Kit (`v1.0.2`)

**1-Command, RAM-Only Docker Deployment** for German **XRechnung 3.0.2 / ZUGFeRD 2.3 (KoSIT v1.6.3)** validation and **Shopify Legacy ScriptTag -> Web Pixel Migration Audits** (March 1, 2027 deadline).

All processing runs **100% in RAM**: the `kosit` JVM daemon lives solely on an `internal: true` Docker bridge (`0` host ports, zero outbound egress), and the `api` container performs zero outbound HTTP calls in application code (only pure offline parsers plus local `http://kosit:8796/`).

---

## Commercial Licensing (Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG)

| Tier | Price (1 Year, No Auto-Renewal) | Scope | Instant Checkout (Stripe) |
|---|---:|---|---|
| **Single Company Self-Host** | **€490** | Unlimited internal CI/CD & ERP validation within 1 legal entity (instant offline Ed25519 JWT) | [Buy Single Company (€490) →](https://liebreichsoftware.com/pricing/?plan=selfhost-company-490) · [Quote PDF](https://liebreichsoftware.com/api/v1/checkout/quote-pdf?product_id=selfhost-company-490&lang=en) |
| **Agency / System House Reseller** | **€1,490** | Deploy across unlimited client environments + private internal forks (instant offline Ed25519 JWT) | [Buy Agency License (€1,490) →](https://liebreichsoftware.com/pricing/?plan=selfhost-agency-1490) · [Quote PDF](https://liebreichsoftware.com/api/v1/checkout/quote-pdf?product_id=selfhost-agency-1490&lang=en) |

### Offline Ed25519 License JWT (`LIEBREICH_LICENSE_JWT`) vs. CI Token (`LIEBREICH_SELFHOST_API_KEY`)
- **`LIEBREICH_LICENSE_JWT`** (commercial license, **0 call-home**): Paste the `EdDSA` JWT (`shk`, `iss: "liebreich-software:liebreich-selfhost-kit"`, `aud: "docker-selfhost-kit"`, `plan: "company_490" | "agency_1490"`) you received after checkout. Verified completely offline at runtime against the pinned Liebreich production Ed25519 public key (`617a039230d0fcbd99c468b7c9c2f96d2ca49befd45d98aceeebab697e0fe67f`, overrideable via `LIEBREICH_LICENSE_PUBLIC_KEY_HEX`). Check status in `GET /health` (`licenseStatus.status`: `"evaluation"` | `"licensed"` | `"invalid"`). An invalid/expired/tampered `LIEBREICH_LICENSE_JWT` **fails closed with HTTP `403`** on all validation endpoints.
- **`LIEBREICH_SELFHOST_API_KEY`** (optional CI/CD transport secret): Protects the HTTP API for internal runners via `X-API-Key` or `Authorization: Bearer` (disables `/docs` and `/openapi.json` when set). Passing a valid paid `shk` Ed25519 JWT in `X-API-Key` / `Authorization: Bearer` is also accepted; tampered/expired JWTs return `HTTP 401`.

See [LICENSE](./LICENSE) for evaluation vs. commercial production terms.
Contact & procurement: `support@liebreichsoftware.com` · [Pricing](https://liebreichsoftware.com/pricing/) · [Trust Center](https://liebreichsoftware.com/trust/)

---

## `<5 Min` Quickstart (Copy-Paste, Verified SHA-256)

### 1. Download & SHA-256-verify upstream KoSIT v1.6.3 + XRechnung 3.0.2 config
```bash
mkdir -p vendor/kosit/config

curl -fSL -o vendor/kosit/validator-1.6.3-standalone.jar \
  https://github.com/itplr-kosit/validator/releases/download/v1.6.3/validator-1.6.3-standalone.jar

curl -fSL -o vendor/kosit/xrechnung-3.0.2-validator-configuration-2026-08-31.zip \
  https://github.com/itplr-kosit/validator-configuration-xrechnung/releases/download/v2026-08-31/xrechnung-3.0.2-validator-configuration-2026-08-31.zip

cat <<'EOF' | sha256sum -c -
799e64befca97d4080e03608c80b85dd5a5ecc5f4ae4f35d1116ec2855b9a7c9  vendor/kosit/validator-1.6.3-standalone.jar
2530cd107c414511c5d0462ec10f886910395abfca820db82e83d70bf01221a8  vendor/kosit/xrechnung-3.0.2-validator-configuration-2026-08-31.zip
EOF

unzip -o vendor/kosit/xrechnung-3.0.2-validator-configuration-2026-08-31.zip -d vendor/kosit/config
test -f vendor/kosit/config/scenarios.xml && echo "KOSIT_ASSETS_READY"
```

### 2. Configure `.env` (commercial JWT + optional CI API key)
```bash
cp .env.example .env
# Optional commercial activation (0 call-home): set LIEBREICH_LICENSE_JWT=eyJhbGciOiJFZERTQS...
# Optional CI runner protection: set LIEBREICH_SELFHOST_API_KEY=<strong-random-token>
```

### 3. Launch in 1 command & verify with the bundled sample invoice
```bash
docker compose up --build -d
curl -s http://127.0.0.1:8080/health
```

The build context is strictly self-contained (`context: .`, `.dockerignore` active, vendored Python engines in `./engines/`). A KoSIT-verified anonymized XRechnung 3.0.2 smoke fixture is bundled at [`samples/sample_invoice.xml`](./samples/sample_invoice.xml).

---

## API Endpoints (Loopback `127.0.0.1:8080` Only)

When `LIEBREICH_SELFHOST_API_KEY` is set, **all endpoints except `GET /health`** require `X-API-Key` or `Authorization: Bearer` (either the configured key or a valid `shk` Ed25519 JWT — checked via HTTP middleware **before** body parsing, so malformed JSON without auth returns `401`, never `422`), and `/docs` + `/openapi.json` are disabled.

| Method & Path | Engine | Input |
|---|---|---|
| `GET /health` | Health & offline license status (unauthenticated) | None (`mode`, `version`, `licenseStatus`) |
| `POST /api/v1/erechnung/precheck` | `engines/erechnung_validator.py` (EN 16931 / BR-DE / BigDecimal / Mod-97) | JSON `{"xml": "<...>"}` (<= 2 MB) |
| `POST /api/v1/erechnung/kosit` | Local KoSIT v1.6.3 (`http://kosit:8796/`, zero host port) | Raw XML (<= 2 MB) or ZUGFeRD PDF (<= 6 MB) |
| `POST /api/v1/shopify-scripttag/analyze-html` | `engines/shopify_scripttag_rescue.py` (offline HTML parser + Web Pixel JS) | JSON `{"storefrontUrl": "https://...", "html": "..."}` |

### Example Calls
```bash
# 1. Instant EN 16931 precheck using bundled sample_invoice.xml (pure Python, RAM-only)
python3 -c 'import json,pathlib; print(json.dumps({"xml": pathlib.Path("samples/sample_invoice.xml").read_text()}))' | \
  curl -s -X POST http://127.0.0.1:8080/api/v1/erechnung/precheck \
  -H 'Content-Type: application/json' \
  -H "X-API-Key: ${LIEBREICH_SELFHOST_API_KEY}" \
  --data-binary @-

# 2. Full local KoSIT v1.6.3 check (bundled sample_invoice.xml or your ZUGFeRD PDF/A-3)
curl -s -X POST http://127.0.0.1:8080/api/v1/erechnung/kosit \
  -H 'Content-Type: application/xml' \
  -H "X-API-Key: ${LIEBREICH_SELFHOST_API_KEY}" \
  --data-binary @samples/sample_invoice.xml

# 3. Offline Shopify ScriptTag -> Customer Events Web Pixel audit
curl -s -X POST http://127.0.0.1:8080/api/v1/shopify-scripttag/analyze-html \
  -H 'Content-Type: application/json' \
  -H "X-API-Key: ${LIEBREICH_SELFHOST_API_KEY}" \
  -d '{"storefrontUrl":"https://demo.myshopify.com/","html":"<script>Shopify.shop=\"demo.myshopify.com\";</script>"}'
```

---

## Security & Network Architecture
- **KoSIT daemon isolation:** `kosit` attaches exclusively to `liebreich-airgap` (`internal: true`) and publishes **zero** host ports. Healthcheck uses `nc -z 127.0.0.1 8796` because KoSIT returns `HTTP 405` on `GET /`.
- **Reliable loopback publishing for `api`:** `api` attaches to `liebreich-airgap` (to reach `kosit:8796`) and `liebreich-ingress` (so `127.0.0.1:8080:8080` forwards cleanly under `userland-proxy=false`, `nftables`, and Podman). Application code makes zero outbound HTTP calls (never calls storefront fetching); operators requiring kernel-enforced egress drop on `api` may add an `nftables`/`iptables` OUTPUT/FORWARD drop rule on `liebreich-ingress`.
- **Immutable runtime:** `read_only: true`, `tmpfs` with `noexec,nosuid`, `cap_drop: [ALL]`, `no-new-privileges:true`, non-root UID `10001`.
- **Resource caps:** `kosit` capped at `576m` RAM / `0.75` CPU; `api` capped at `256m` RAM / `1.0` CPU.
- **No legal/tax advice:** Technical validation & migration tooling only (not legal or tax advice under German RDG/StBerG).
