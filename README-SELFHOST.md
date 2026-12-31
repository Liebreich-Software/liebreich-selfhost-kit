# Liebreich Air-Gapped Compliance Self-Host Kit (`v1.0.2`)

> This file mirrors [`README.md`](./README.md) (`v1.0.2`) for backward compatibility with existing bookmarks and deployment scripts.

See [`README.md`](./README.md) for the full commercial licensing table, offline Ed25519 `LIEBREICH_LICENSE_JWT` verification details, and `<5 min` SHA-256-verified KoSIT v1.6.3 onboarding instructions.

### Quick API Verification (`samples/sample_invoice.xml`)
```bash
# 1. Instant EN 16931 precheck (pure Python, RAM-only)
python3 -c 'import json,pathlib; print(json.dumps({"xml": pathlib.Path("samples/sample_invoice.xml").read_text()}))' | \
  curl -s -X POST http://127.0.0.1:8080/api/v1/erechnung/precheck \
  -H 'Content-Type: application/json' \
  -H "X-API-Key: ${LIEBREICH_SELFHOST_API_KEY}" \
  --data-binary @-

# 2. Full local KoSIT v1.6.3 check (bundled sample_invoice.xml or ZUGFeRD PDF/A-3)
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
