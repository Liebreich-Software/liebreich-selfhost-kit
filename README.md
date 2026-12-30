# Liebreich Air-Gapped Compliance Self-Host Kit (`v1.0.2`)

**1-Command, RAM-Only Docker Deployment** for German **XRechnung 3.0.2 / ZUGFeRD 2.3 (KoSIT v1.6.3)** validation and **Shopify Legacy ScriptTag -> Web Pixel Migration Audits** (March 1, 2027 deadline).

All processing runs **100% in RAM**: the `kosit` JVM daemon lives solely on an `internal: true` Docker bridge (`0` host ports, zero outbound egress), and the `api` container performs zero outbound HTTP calls in application code (only pure offline parsers plus local `http://kosit:8796/`).

---

## Commercial Licensing (Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.)

| Tier | Price (1 Year, No Auto-Renewal) | Scope | Instant Checkout (Stripe) |
|---|---:|---|---|
| **Single Company Self-Host** | **€490** | Unlimited internal CI/CD & ERP validation within 1 legal entity (instant offline Ed25519 JWT) | [Buy Single Company (€490) →](https://liebreichsoftware.com/pricing/?plan=selfhost-company-490) · [Quote PDF](https://liebreichsoftware.com/api/v1/checkout/quote-pdf?product_id=selfhost-company-490&lang=en) |
| **Agency / System House Reseller** | **€1,490** | Deploy across unlimited client environments + private internal forks (instant offline Ed25519 JWT) | [Buy Agency License (€1,490) →](https://liebreichsoftware.com/pricing/?plan=selfhost-agency-1490) · [Quote PDF](https://liebreichsoftware.com/api/v1/checkout/quote-pdf?product_id=selfhost-agency-1490&lang=en) |

See [LICENSE](./LICENSE) for evaluation vs. commercial production terms.
Contact & procurement: `support@liebreichsoftware.com` · [Pricing](https://liebreichsoftware.com/pricing/) · [Trust Center](https://liebreichsoftware.com/trust/)

---

## Quickstart (3 Steps, Self-Contained Build Context)

### 1. Stage upstream KoSIT v1.6.3 artifacts locally
Download the open-source [KoSIT Validator v1.6.3](https://github.com/itplr-kosit/validator) standalone JAR and the upstream XRechnung 3.0.2 validator configuration pack (`scenarios.xml` + XSD/Schematron files), verify their SHA-256 digests, and place them in:

```text
liebreich-selfhost-kit/vendor/kosit/validator-1.6.3-standalone.jar
liebreich-selfhost-kit/vendor/kosit/config/scenarios.xml
liebreich-selfhost-kit/vendor/kosit/config/...
```

*(Or bind-mount an existing local KoSIT directory into `kosit` inside `docker-compose.yml`.)*

### 2. Configure optional internal API key
```bash
cp .env.example .env
# Recommended: set LIEBREICH_SELFHOST_API_KEY=<strong-random-token>
```

### 3. Launch in 1 command
```bash
docker compose up --build -d
curl -s http://127.0.0.1:8080/health
```

The build context is strictly self-contained (`context: .`, `.dockerignore` active, vendored Python engines in `./engines/`).

---

## API Endpoints (Loopback `127.0.0.1:8080` Only)

When `LIEBREICH_SELFHOST_API_KEY` is set, **all endpoints except `GET /health`** require `X-API-Key` or `Authorization: Bearer` (checked via HTTP middleware **before** body parsing — malformed JSON without a key returns `401`, never `422`), and `/docs` + `/openapi.json` are disabled.

| Method & Path | Engine | Input |
|---|---|---|
| `GET /health` | Health probe (unauthenticated) | None (`mode: "air-gapped-ram-only"`) |
| `POST /api/v1/erechnung/precheck` | `engines/erechnung_validator.py` (EN 16931 / BR-DE / BigDecimal / Mod-97) | JSON `{"xml": "<...>"}` (<= 2 MB) |
| `POST /api/v1/erechnung/kosit` | Local KoSIT v1.6.3 (`http://kosit:8796/`, zero host port) | Raw XML (<= 2 MB) or ZUGFeRD PDF (<= 6 MB) |
| `POST /api/v1/shopify-scripttag/analyze-html` | `engines/shopify_scripttag_rescue.py` (offline HTML parser + Web Pixel JS) | JSON `{"storefrontUrl": "https://...", "html": "..."}` |

### Example Calls
```bash
# 1. Instant EN 16931 precheck (pure Python, RAM-only)
curl -s -X POST http://127.0.0.1:8080/api/v1/erechnung/precheck \
  -H 'Content-Type: application/json' \
  -H "X-API-Key: ${LIEBREICH_SELFHOST_API_KEY}" \
  -d '{"xml":"<rsm:CrossIndustryInvoice ...>...</rsm:CrossIndustryInvoice>"}'

# 2. Full local KoSIT v1.6.3 check (raw XML or ZUGFeRD PDF/A-3)
curl -s -X POST http://127.0.0.1:8080/api/v1/erechnung/kosit \
  -H 'Content-Type: application/xml' \
  -H "X-API-Key: ${LIEBREICH_SELFHOST_API_KEY}" \
  --data-binary @invoice.xml

# 3. Offline Shopify ScriptTag -> Customer Events Web Pixel audit
curl -s -X POST http://127.0.0.1:8080/api/v1/shopify-scripttag/analyze-html \
  -H 'Content-Type: application/json' \
  -H "X-API-Key: ${LIEBREICH_SELFHOST_API_KEY}" \
  -d '{"storefrontUrl":"https://demo.myshopify.com/","html":"<script>...</script>"}'
```

---

## Security & Network Architecture
- **KoSIT daemon isolation:** `kosit` attaches exclusively to `liebreich-airgap` (`internal: true`) and publishes **zero** host ports. Healthcheck uses `nc -z 127.0.0.1 8796` because KoSIT returns `HTTP 405` on `GET /`.
- **Reliable loopback publishing for `api`:** `api` attaches to `liebreich-airgap` (to reach `kosit:8796`) and `liebreich-ingress` (so `127.0.0.1:8080:8080` forwards cleanly under `userland-proxy=false`, `nftables`, and Podman). Application code makes zero outbound HTTP calls (never calls storefront fetching); operators requiring kernel-enforced egress drop on `api` may add an `nftables`/`iptables` OUTPUT/FORWARD drop rule on `liebreich-ingress`.
- **Immutable runtime:** `read_only: true`, `tmpfs` with `noexec,nosuid`, `cap_drop: [ALL]`, `no-new-privileges:true`, non-root UID `10001`.
- **Resource caps:** `kosit` capped at `576m` RAM / `0.75` CPU; `api` capped at `256m` RAM / `1.0` CPU.
- **No legal/tax advice:** Technical validation & migration tooling only (not legal or tax advice under German RDG/StBerG).
