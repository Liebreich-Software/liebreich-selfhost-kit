"""Liebreich Software — RAM-Only Local KoSIT v1.6.3 Validator Daemon Client & Protocol Renderer.

Communicates exclusively over loopback (`http://127.0.0.1:8796/`) with the hardened
`liebreich-kosit-validator.service` (Open-Source KoSIT Validator v1.6.3 + XRechnung 3.0.2
configuration). Performs strict pre-validation and ZUGFeRD/Factur-X PDF XML extraction
via `erechnung_validator` strictly in RAM before forwarding pure XML to KoSIT.
Persists ZERO bytes of customer invoice data to disk.
"""

from __future__ import annotations

import asyncio
import hashlib
import html as html_lib
import os
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

import httpx

import erechnung_validator

KOSIT_DAEMON_URL = (os.environ.get("LIEBREICH_KOSIT_URL") or "http://127.0.0.1:8796/").strip()
KOSIT_TIMEOUT_SECONDS = float(os.environ.get("LIEBREICH_KOSIT_TIMEOUT_SEC") or "18.0")
KOSIT_CONCURRENCY_LIMIT = max(1, int(os.environ.get("LIEBREICH_KOSIT_MAX_CONCURRENCY") or "2"))
KOSIT_SEMAPHORE = asyncio.Semaphore(KOSIT_CONCURRENCY_LIMIT)

NS_REP = "http://www.xoev.de/de/validator/varl/1"
NS_S = "http://www.xoev.de/de/validator/framework/1/scenarios"
KOSIT_CONFIG_LABEL = "XRechnung 3.0.2 (KoSIT 2026-09-02)"


class KositDaemonError(RuntimeError):
    def __init__(self, code: str, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def _el_text(el: ET.Element | None) -> str:
    return (el.text or "").strip() if el is not None else ""


def extract_clean_xml_bytes(raw_input: str | bytes) -> tuple[bytes, str]:
    """Validate payload size, unpack ZUGFeRD/Factur-X PDF if needed, block XXE/DoS, return UTF-8 XML bytes."""
    source_kind = "xml"
    if isinstance(raw_input, bytes):
        if erechnung_validator.is_pdf_payload(raw_input):
            if len(raw_input) > erechnung_validator.MAX_PDF_UPLOAD_BYTES:
                raise erechnung_validator.ERechnungValidationError(
                    "payload_too_large", "ZUGFeRD-PDF überschreitet das 6-MB-Limit."
                )
            source_kind = "zugferd-pdf"
            extracted = erechnung_validator.extract_xml_from_pdf_bytes(raw_input)
            if not extracted:
                raise erechnung_validator.ERechnungValidationError(
                    "no_embedded_xml",
                    "Kein eingebettetes ZUGFeRD-/Factur-X-/XRechnung-XML im PDF gefunden (normales PDF ist keine E-Rechnung nach EN 16931).",
                )
            xml_text = extracted
        else:
            if len(raw_input) > erechnung_validator.MAX_XML_BYTES:
                raise erechnung_validator.ERechnungValidationError(
                    "payload_too_large", "XML-Datei überschreitet das 2-MB-Limit."
                )
            xml_text = erechnung_validator.decode_xml_bytes(raw_input)
    else:
        xml_text = raw_input
        if len(xml_text.encode("utf-8")) > erechnung_validator.MAX_XML_BYTES:
            raise erechnung_validator.ERechnungValidationError(
                "payload_too_large", "XML überschreitet das 2-MB-Limit."
            )
        xml_text = erechnung_validator.normalize_xml_prolog_to_utf8(xml_text)

    if not xml_text or not xml_text.startswith("<"):
        raise erechnung_validator.ERechnungValidationError(
            "invalid_xml",
            "Bitte gültiges XRechnung-/ZUGFeRD-XML einfügen oder eine ZUGFeRD-PDF-Datei hochladen.",
        )

    erechnung_validator._reject_unsafe_xml(xml_text)
    try:
        parsed_root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise erechnung_validator.ERechnungValidationError(
            "xml_syntax_error", f"XML-Syntaxfehler: {exc}"
        ) from exc
    erechnung_validator._check_xml_tree_bounds(parsed_root)

    xml_bytes = xml_text.encode("utf-8")
    if len(xml_bytes) > erechnung_validator.MAX_XML_BYTES:
        raise erechnung_validator.ERechnungValidationError(
            "payload_too_large", "XML überschreitet das 2-MB-Limit."
        )
    return xml_bytes, source_kind


def parse_kosit_report_xml(report_bytes: bytes) -> dict[str, Any]:
    """Parse KoSIT `varl/1` XML validation report strictly in RAM."""
    if not report_bytes or b"<" not in report_bytes:
        raise KositDaemonError("kosit_empty_report", "KoSIT-Validator hat keinen gültigen Prüfbericht geliefert.")
    try:
        root = ET.fromstring(report_bytes)
    except ET.ParseError as exc:
        raise KositDaemonError("kosit_parse_error", f"KoSIT-Prüfbericht konnte nicht geparst werden: {exc}") from exc

    engine_name = _el_text(root.find(f"{{{NS_REP}}}engine/{{{NS_REP}}}name")) or "KoSIT Validator 1.6.3"
    valid_attr = root.attrib.get("valid") == "true"
    assessment = root.find(f"{{{NS_REP}}}assessment")
    accepted = assessment is not None and assessment.find(f"{{{NS_REP}}}accept") is not None
    no_scenario = root.find(f"{{{NS_REP}}}noScenarioMatched") is not None

    scenario_name: str | None = None
    scenario_el = root.find(f"{{{NS_REP}}}scenarioMatched/{{{NS_S}}}scenario")
    if scenario_el is not None:
        scenario_name = _el_text(scenario_el.find(f"{{{NS_S}}}name")) or None

    steps: list[dict[str, Any]] = []
    messages: list[dict[str, str]] = []
    container = root.find(f"{{{NS_REP}}}scenarioMatched")
    if container is not None:
        for step in container.findall(f"{{{NS_REP}}}validationStepResult"):
            res = step.find(f"{{{NS_S}}}resource")
            res_name = _el_text(res.find(f"{{{NS_S}}}name")) if res is not None else ""
            steps.append(
                {
                    "id": str(step.attrib.get("id") or ""),
                    "valid": step.attrib.get("valid") == "true",
                    "resource": res_name,
                }
            )
            for msg in step.findall(f"{{{NS_REP}}}message"):
                messages.append(
                    {
                        "code": str(msg.attrib.get("code") or "").strip(),
                        "level": str(msg.attrib.get("level") or "error").strip().lower(),
                        "text": _el_text(msg),
                        "location": str(msg.attrib.get("xpathLocation") or "").strip(),
                    }
                )

    rule_codes = sorted({m["code"] for m in messages if m["code"]})
    error_count = sum(1 for m in messages if m["level"] in ("error", "fatal"))
    warning_count = sum(1 for m in messages if m["level"] == "warning")
    is_accepted = bool(accepted and valid_attr and not no_scenario and error_count == 0)

    return {
        "engine": engine_name,
        "configLabel": KOSIT_CONFIG_LABEL,
        "valid": bool(valid_attr),
        "accepted": is_accepted,
        "verdict": "ACCEPTED" if is_accepted else "REJECTED",
        "scenario": scenario_name,
        "noScenarioMatched": bool(no_scenario),
        "steps": steps,
        "messages": messages,
        "ruleCodes": rule_codes,
        "errorCount": error_count,
        "warningCount": warning_count,
        "messageCount": len(messages),
    }


async def check_kosit_daemon_health() -> dict[str, Any]:
    """Check whether the local loopback KoSIT daemon socket is reachable."""
    try:
        async with httpx.AsyncClient(timeout=2.5) as client:
            resp = await client.get(KOSIT_DAEMON_URL)
        # With -G (GUI disabled), KoSIT daemon answers HTTP 404/405/200 on GET `/` — any HTTP response proves up.
        return {
            "kositDaemon": "up",
            "httpStatus": resp.status_code,
            "engine": "KoSIT Validator 1.6.3",
            "configLabel": KOSIT_CONFIG_LABEL,
        }
    except Exception as exc:
        return {
            "kositDaemon": "down",
            "error": type(exc).__name__,
            "engine": "KoSIT Validator 1.6.3",
            "configLabel": KOSIT_CONFIG_LABEL,
        }


async def validate_with_kosit_daemon(raw_input: str | bytes) -> dict[str, Any]:
    """Validate XML or ZUGFeRD PDF against local loopback KoSIT daemon strictly in RAM."""
    xml_bytes, source_kind = await asyncio.to_thread(extract_clean_xml_bytes, raw_input)
    doc_sha256 = hashlib.sha256(xml_bytes).hexdigest()

    t0 = time.perf_counter()
    try:
        async with KOSIT_SEMAPHORE:
            async with httpx.AsyncClient(timeout=KOSIT_TIMEOUT_SECONDS) as client:
                resp = await client.post(
                    KOSIT_DAEMON_URL,
                    content=xml_bytes,
                    headers={"Content-Type": "application/xml; charset=utf-8"},
                )
    except httpx.TimeoutException as exc:
        raise KositDaemonError(
            "kosit_timeout",
            "Der lokale KoSIT-Validator hat das Zeitlimit überschritten. Bitte erneut versuchen (kein Prüflauf abgezogen).",
            status_code=504,
        ) from exc
    except Exception as exc:
        raise KositDaemonError(
            "kosit_unavailable",
            "Der lokale KoSIT-Validator ist kurzfristig nicht erreichbar. Bitte in wenigen Sekunden erneut versuchen (kein Prüflauf abgezogen).",
            status_code=503,
        ) from exc

    duration_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    # KoSIT Daemon returns HTTP 200 (accepted) or HTTP 406 (rejected) — both carry the varl/1 XML report.
    if resp.status_code not in (200, 406) or b"<" not in resp.content:
        raise KositDaemonError(
            "kosit_http_error",
            f"KoSIT-Validator meldete unerwarteten Status HTTP {resp.status_code} (kein Prüflauf abgezogen).",
            status_code=502,
        )

    parsed = await asyncio.to_thread(parse_kosit_report_xml, resp.content)
    report_xml_str = resp.content.decode("utf-8", errors="replace")
    report_xml_sha256 = hashlib.sha256(resp.content).hexdigest()
    checked_at_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return {
        "tool": "kosit-report",
        "checkedAtIso": checked_at_iso,
        "sourceKind": source_kind,
        "documentSha256": doc_sha256,
        "kositReportXmlSha256": report_xml_sha256,
        "kositHttpStatus": resp.status_code,
        "durationMs": duration_ms,
        **parsed,
        "kositReportXml": report_xml_str,
    }


def render_kosit_protocol_html(
    report: dict[str, Any],
    *,
    order_id: str = "",
    proof: dict[str, Any] | None = None,
) -> str:
    """Build a standalone, print-ready German HTML/PDF KoSIT Prüfprotokoll (100 % HTML-escaped)."""
    esc = html_lib.escape
    accepted = bool(report.get("accepted"))
    verdict = "KONFORM (ACCEPTED)" if accepted else "ABGELEHNT (REJECTED)"
    verdict_bg = "#e8f8ef" if accepted else "#fef0f0"
    verdict_fg = "#146c43" if accepted else "#b42318"
    verdict_border = "rgba(20, 108, 67, 0.28)" if accepted else "rgba(180, 35, 24, 0.28)"

    steps = report.get("steps") or []
    step_rows = []
    for st in steps:
        ok = bool(st.get("valid"))
        badge = '<span class="b-ok">PASS</span>' if ok else '<span class="b-err">FAIL</span>'
        step_rows.append(
            f"<tr><td><code>{esc(str(st.get('id') or ''))}</code></td>"
            f"<td>{esc(str(st.get('resource') or 'XML Well-Formedness'))}</td>"
            f"<td>{badge}</td></tr>"
        )
    if not step_rows:
        step_rows.append('<tr><td colspan="3">Kein passendes XRechnung-/EN-16931-Szenario erkannt (noScenarioMatched).</td></tr>')

    msgs = report.get("messages") or []
    msg_rows = []
    for m in msgs:
        lvl = str(m.get("level") or "error").upper()
        cls = "b-warn" if lvl == "WARNING" else "b-err"
        msg_rows.append(
            f"<tr>"
            f"<td><code>{esc(str(m.get('code') or '—'))}</code></td>"
            f"<td><span class=\"{cls}\">{esc(lvl)}</span></td>"
            f"<td>{esc(str(m.get('text') or ''))}"
            + (f"<div class=\"xpath\">{esc(str(m.get('location') or ''))}</div>" if m.get("location") else "")
            + "</td></tr>"
        )
    if not msg_rows:
        if accepted:
            msg_rows.append('<tr><td colspan="3">0 Schematron- oder Schema-Fehler. Die Rechnung erfüllt das ausgewählte EN-16931-/XRechnung-3.0.2-Szenario.</td></tr>')
        else:
            msg_rows.append('<tr><td colspan="3">Kein gültiges EN-16931-/XRechnung-Szenario erkannt (z. B. ungültige CustomizationID / BT-24).</td></tr>')

    proof_html = ""
    if isinstance(proof, dict):
        proof_html = (
            '<section class="box">'
            "<h2>Kryptografisches Ed25519-Prüfsiegel</h2>"
            "<dl class=\"meta\">"
            f"<dt>Algorithmus / Key-ID</dt><dd><code>{esc(str(proof.get('alg') or 'Ed25519'))}</code> &middot; <code>{esc(str(proof.get('kid') or '—'))}</code></dd>"
            f"<dt>Payload SHA-256</dt><dd><code>{esc(str(proof.get('payloadSha256') or '—'))}</code></dd>"
            f"<dt>Signatur (Base64URL)</dt><dd><code class=\"wrap\">{esc(str(proof.get('signatureB64u') or '—'))}</code></dd>"
            f"<dt>Ausgestellt (UTC)</dt><dd>{esc(str(proof.get('issuedAtIso') or '—'))}</dd>"
            f"<dt>Öffentlicher Verifier</dt><dd>https://liebreichsoftware.com/verify/ &middot; JWKS: https://liebreichsoftware.com/.well-known/jwks.json</dd>"
            "</dl></section>"
        )

    credit_html = ""
    if not accepted:
        ref_txt = f" unter Angabe Ihrer Auftrags-ID <code>{esc(order_id)}</code>" if order_id else ""
        credit_html = (
            '<section class="box box-credit">'
            "<h2>19 &euro; volle Anrechnung auf den 48h-Fix (390 &euro; Endpreis, &sect; 19 UStG)</h2>"
            f"<p>Ihre Rechnung wurde vom Open-Source-KoSIT-Validator v1.6.3 abgelehnt. Bei Beauftragung des "
            f"<strong>XRechnung-/ZUGFeRD-48h-Fixpakets (390 &euro; Endpreis gem. &sect; 19 UStG)</strong>{ref_txt} "
            f"werden die bereits gezahlten <strong>19 &euro; vollständig angerechnet</strong> (effektiv 371 &euro; Endpreis). "
            f"Buchung: https://liebreichsoftware.com/de/e-rechnung-48h-fix/</p>"
            "</section>"
        )

    return f"""<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<title>KoSIT-Validator-Prüfbericht (XRechnung 3.0.2) — {esc(verdict)}</title>
<style>
  @page {{ size: A4; margin: 14mm 12mm 16mm; }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "IBM Plex Sans", "Segoe UI", Roboto, Arial, sans-serif;
    color: #111315;
    background: linear-gradient(180deg, #f6f7fa 0%, #eef1f6 100%);
    margin: 0;
    padding: 28px 20px;
    line-height: 1.5;
    font-size: 13px;
    -webkit-font-smoothing: antialiased;
  }}
  .wrap-page {{ max-width: 920px; margin: 0 auto; }}
  header {{
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    padding: 18px 22px;
    margin-bottom: 18px;
    border-radius: 18px;
    background: linear-gradient(165deg, rgba(255, 255, 255, 0.96), rgba(246, 248, 252, 0.88));
    border: 1px solid rgba(17, 19, 21, 0.09);
    box-shadow: 0 1px 0 rgba(255, 255, 255, 0.95) inset, 0 12px 30px rgba(17, 19, 21, 0.06);
  }}
  .kicker {{ font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #1849a9; margin: 0 0 4px; }}
  h1 {{ margin: 0; font-size: 20px; line-height: 1.24; color: #111315; letter-spacing: -0.015em; }}
  h2 {{ margin: 0 0 10px; font-size: 14.5px; color: #111315; border-bottom: 1px solid rgba(17, 19, 21, 0.08); padding-bottom: 6px; }}
  .verdict {{ padding: 6px 13px; border-radius: 999px; font-weight: 700; font-size: 12px; border: 1px solid {verdict_border}; background: {verdict_bg}; color: {verdict_fg}; white-space: nowrap; }}
  .box {{
    border: 1px solid rgba(17, 19, 21, 0.09);
    border-radius: 16px;
    background: linear-gradient(165deg, rgba(255, 255, 255, 0.95), rgba(248, 250, 253, 0.88));
    box-shadow: 0 1px 0 rgba(255, 255, 255, 0.94) inset, 0 8px 22px rgba(17, 19, 21, 0.05);
    padding: 16px 18px;
    margin-bottom: 16px;
    break-inside: avoid;
  }}
  .box-credit {{ border-color: rgba(24, 73, 169, 0.24); background: linear-gradient(165deg, rgba(255, 255, 255, 0.96), rgba(238, 243, 252, 0.88)); }}
  dl.meta {{ display: grid; grid-template-columns: 205px 1fr; gap: 6px 14px; margin: 0; }}
  dl.meta dt {{ font-weight: 600; color: #505662; }}
  dl.meta dd {{ margin: 0; color: #111315; word-break: break-word; }}
  table {{ width: 100%; border-collapse: separate; border-spacing: 0; margin-top: 6px; font-size: 12px; border: 1px solid rgba(17, 19, 21, 0.09); border-radius: 10px; overflow: hidden; }}
  th, td {{ border-bottom: 1px solid rgba(17, 19, 21, 0.08); padding: 7px 10px; text-align: left; vertical-align: top; }}
  tr:last-child td {{ border-bottom: 0; }}
  th {{ background: rgba(244, 245, 247, 0.9); font-weight: 600; color: #343942; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.5px; background: rgba(24, 73, 169, 0.06); padding: 1px 4px; border-radius: 4px; color: #111315; }}
  code.wrap {{ overflow-wrap: anywhere; }}
  .xpath {{ margin-top: 4px; font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 10.5px; color: #505662; overflow-wrap: anywhere; }}
  .b-ok {{ display: inline-block; padding: 2px 8px; border-radius: 999px; background: #e8f8ef; color: #146c43; font-weight: 700; font-size: 11px; }}
  .b-err {{ display: inline-block; padding: 2px 8px; border-radius: 999px; background: #fef0f0; color: #b42318; font-weight: 700; font-size: 11px; }}
  .b-warn {{ display: inline-block; padding: 2px 8px; border-radius: 999px; background: #fef7e0; color: #9a5b00; font-weight: 700; font-size: 11px; }}
  footer {{ margin-top: 18px; padding-top: 12px; border-top: 1px solid rgba(17, 19, 21, 0.09); font-size: 11px; color: #505662; text-align: center; }}
  @media print {{
    body {{ background: #ffffff !important; padding: 0; }}
    header, .box {{ box-shadow: none !important; background: #ffffff !important; }}
  }}
</style>
</head>
<body>
<div class="wrap-page">
  <header>
    <div>
      <p class="kicker">Liebreich Software &middot; KoSIT-Validator-Prüfbericht (Open-Source-KoSIT v1.6.3 &middot; XRechnung 3.0.2)</p>
      <h1>Technisches Prüfprotokoll: {esc(str(report.get('scenario') or 'Unbekanntes Szenario'))}</h1>
    </div>
    <div class="verdict">{esc(verdict)}</div>
  </header>

  <section class="box">
    <h2>Prüf-Metadaten (Zero-Storage RAM-Prüfung)</h2>
    <dl class="meta">
      <dt>Prüf-Engine</dt><dd>{esc(str(report.get('engine') or 'KoSIT Validator 1.6.3'))} &middot; {esc(str(report.get('configLabel') or KOSIT_CONFIG_LABEL))}</dd>
      <dt>Ergebnis / Befunde</dt><dd><strong>{esc(verdict)}</strong> &middot; {esc(str(report.get('errorCount', 0)))} Fehler &middot; {esc(str(report.get('warningCount', 0)))} Warnungen</dd>
      <dt>Prüfzeitpunkt (UTC)</dt><dd>{esc(str(report.get('checkedAtIso') or '—'))} ({esc(str(report.get('durationMs', '—')))} ms)</dd>
      <dt>Eingabeformat</dt><dd>{esc(str(report.get('sourceKind') or 'xml'))}</dd>
      <dt>Geprüftes XML (SHA-256)</dt><dd><code class="wrap">{esc(str(report.get('documentSha256') or '—'))}</code></dd>
      <dt>KoSIT-XML-Report (SHA-256)</dt><dd><code class="wrap">{esc(str(report.get('kositReportXmlSha256') or '—'))}</code></dd>
      {f'<dt>Auftrags-ID</dt><dd><code>{esc(order_id)}</code></dd>' if order_id else ''}
    </dl>
  </section>

  <section class="box">
    <h2>Validierungsschritte (XSD &amp; Schematron)</h2>
    <table>
      <thead><tr><th>Schritt</th><th>Ressource</th><th>Status</th></tr></thead>
      <tbody>{"".join(step_rows)}</tbody>
    </table>
  </section>

  <section class="box">
    <h2>KoSIT-Befunde &amp; Schematron-Regelcodes ({esc(str(report.get('messageCount', 0)))})</h2>
    <table>
      <thead><tr><th>Regel-Code</th><th>Stufe</th><th>Meldung &amp; XPath-Position</th></tr></thead>
      <tbody>{"".join(msg_rows)}</tbody>
    </table>
  </section>

  {proof_html}
  {credit_html}

  <footer>
    Erstellt von Liebreich Software (privater Softwareanbieter, keine Behörde — https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/) &middot;
    Prüfbericht auf Basis des Open-Source-KoSIT-Validators v1.6.3 (XRechnung 3.0.2) &middot;
    Verarbeitung 100 % im Arbeitsspeicher ohne Festplattenspeicherung der Rechnungsdatei &middot;
    Rein technische EN-16931-Konformitätsprüfung, keine Rechts- oder Steuerberatung.
  </footer>
</div>
</body>
</html>
"""
