"""Liebreich Software — Zero-Dependency Deterministic XRechnung & ZUGFeRD (EN 16931) Validator.

Pure Python stdlib XML validator (with full-document XXE / DTD / entity-expansion /
billion-laughs / zip-bomb / depth / node-count protection) plus ZUGFeRD / Factur-X
embedded XML extraction from PDF bytes. Persists ZERO bytes to disk.

Supports:
- UBL 2.1 Invoice & CreditNote (`urn:oasis:names:specification:ubl:schema:xsd:Invoice-2`)
- UN/CEFACT CrossIndustryInvoice CII (`urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100`)
- ZUGFeRD 2.x / Factur-X PDFs (extracts embedded XML stream directly in memory)
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
import zlib
from datetime import datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN, ROUND_HALF_UP
from typing import Any

MAX_XML_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap for raw XML and extracted embedded XML
MAX_PDF_UPLOAD_BYTES = 6 * 1024 * 1024  # 6 MiB raw ZUGFeRD/Factur-X PDF/A-3 upload cap (fonts/logos/GTCs)
MAX_PDF_DECOMPRESSED_BUDGET = 8 * 1024 * 1024  # 8 MiB total decompression cap across all PDF streams
MAX_PDF_STREAMS = 256


_SAFE_XML_ENCODINGS: dict[str, str] = {
    "utf-8": "utf-8",
    "utf8": "utf-8",
    "ascii": "ascii",
    "us-ascii": "ascii",
    "iso-8859-1": "iso-8859-1",
    "iso8859-1": "iso-8859-1",
    "iso_8859-1": "iso-8859-1",
    "latin-1": "iso-8859-1",
    "latin1": "iso-8859-1",
    "iso-8859-15": "iso-8859-15",
    "iso8859-15": "iso-8859-15",
    "windows-1252": "cp1252",
    "cp1252": "cp1252",
}
_XML_DECL_ENCODING_BYTES_RE = re.compile(
    rb'^\s*<\?xml\b[^?]{0,180}?\bencoding\s*=\s*["\']([A-Za-z0-9._-]+)["\']',
    re.IGNORECASE,
)
_XML_DECL_ENCODING_STR_RE = re.compile(
    r'^(<\?xml\b[^?]{0,180}?\bencoding\s*=\s*)(["\'])([^"\']+)\2',
    re.IGNORECASE,
)


def is_pdf_payload(raw_input: bytes) -> bool:
    """O(1) magic-header check for raw PDF bytes (tolerates leading whitespace & UTF-8 BOM)."""
    if not isinstance(raw_input, (bytes, bytearray)):
        return False
    head = bytes(raw_input[:64])
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:]
    return head.lstrip().startswith(b"%PDF")


def normalize_xml_prolog_to_utf8(xml_text: str) -> str:
    """Strip leading whitespace/BOM and rewrite non-UTF-8 XML encoding prolog to UTF-8."""
    cleaned = (xml_text or "").lstrip(" \t\r\n\ufeff").rstrip()
    m = _XML_DECL_ENCODING_STR_RE.match(cleaned)
    if m and m.group(3).strip().lower() not in ("utf-8", "utf8"):
        cleaned = f'{m.group(1)}{m.group(2)}UTF-8{m.group(2)}{cleaned[m.end():]}'
    return cleaned


def decode_xml_bytes(raw_bytes: bytes) -> str:
    """Decode real-world German ERP XML bytes (UTF-8/BOM, UTF-16 LE/BE BOM, ISO-8859-1, cp1252) to clean UTF-8 str.

    Preserves German umlauts and rewrites any non-UTF-8 XML encoding prolog to UTF-8 so downstream
    UTF-8 parsers (ElementTree & KoSIT v1.6.3) never suffer encoding mismatches. Genuine null-bytes
    are preserved so `_reject_unsafe_xml()` still fails closed.
    """
    if not isinstance(raw_bytes, (bytes, bytearray)):
        return normalize_xml_prolog_to_utf8(str(raw_bytes))
    data = bytes(raw_bytes)
    # 1. UTF-16 LE / BE with BOM (common from Windows .NET XmlSerializer / Sage / legacy ERP exports)
    if data.startswith((b"\xff\xfe", b"\xfe\xff")) and not data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        try:
            text = data.decode("utf-16")
            return normalize_xml_prolog_to_utf8(text)
        except UnicodeDecodeError:
            pass

    # Strip leading ASCII whitespace + UTF-8 BOM before sniffing encoding declaration
    sniff_head = data[:256].lstrip(b" \t\r\n")
    if sniff_head.startswith(b"\xef\xbb\xbf"):
        sniff_head = sniff_head[3:].lstrip(b" \t\r\n")

    # 2. Explicit XML encoding declaration (e.g. encoding="ISO-8859-1" / "windows-1252")
    decl_match = _XML_DECL_ENCODING_BYTES_RE.match(sniff_head)
    if decl_match:
        declared_raw = decl_match.group(1).decode("ascii", errors="ignore").strip().lower()
        codec = _SAFE_XML_ENCODINGS.get(declared_raw)
        if codec and codec not in ("utf-8", "ascii"):
            try:
                text = data.decode(codec)
            except UnicodeDecodeError:
                text = data.decode(codec, errors="replace")
            return normalize_xml_prolog_to_utf8(text)

    # 3. Strict UTF-8 (with optional leading whitespace + UTF-8 BOM), falling back to cp1252 for legacy umlauts
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        stripped = data[3:] if data.startswith(b"\xef\xbb\xbf") else data
        text = stripped.decode("cp1252", errors="replace")
    return normalize_xml_prolog_to_utf8(text)
MAX_XML_ELEMENTS = 50_000
MAX_XML_DEPTH = 64

DATE_ISO_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$", re.ASCII)
DATE_102_RE = re.compile(r"^[0-9]{8}$", re.ASCII)
IBAN_RE = re.compile(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$", re.ASCII)
CURRENCY_RE = re.compile(r"^[A-Z]{3}$", re.ASCII)
COUNTRY_RE = re.compile(r"^[A-Z]{2}$", re.ASCII)
AMOUNT_RE = re.compile(r"^[+-]?[0-9]{1,12}(?:\.[0-9]{1,6})?$", re.ASCII)
XRECHNUNG_ALLOWED_TYPE_CODES = frozenset({"326", "380", "384", "389", "381", "875", "876", "877"})
XRECHNUNG_PATCH_URN_RE = re.compile(r"xrechnung_3\.0\.[0-9]+", re.IGNORECASE | re.ASCII)
UNSAFE_XML_DECL_RE = re.compile(
    r"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)\b|<\?\s*xml-stylesheet\b",
    re.IGNORECASE,
)


class ERechnungValidationError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _iban_mod97_valid(raw_iban: str) -> bool:
    clean = re.sub(r"\s+", "", (raw_iban or "").upper())
    if not clean.isascii() or not IBAN_RE.match(clean):
        return False
    rearranged = clean[4:] + clean[:4]
    digits = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    try:
        return int(digits) % 97 == 1
    except ValueError:
        return False


def _is_valid_calendar_date(raw_date: str) -> bool:
    """Strictly validate ASCII ISO-8601 (`YYYY-MM-DD`) or CII 102 (`YYYYMMDD`) calendar date."""
    s = (raw_date or "").strip()
    if not s or not s.isascii():
        return False
    fmt: str | None = None
    if DATE_ISO_RE.match(s):
        fmt = "%Y-%m-%d"
    elif DATE_102_RE.match(s):
        fmt = "%Y%m%d"
    else:
        return False
    try:
        dt = datetime.strptime(s, fmt)
    except ValueError:
        return False
    return 1900 <= dt.year <= 2100


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _find_text(root: ET.Element, path_locals: list[str]) -> str:
    """Walk element tree matching local tag names (namespace-agnostic)."""
    cur = [root]
    for name in path_locals:
        nxt: list[ET.Element] = []
        for el in cur:
            for child in el:
                if _local(child.tag) == name:
                    nxt.append(child)
        cur = nxt
        if not cur:
            return ""
    for el in cur:
        txt = (el.text or "").strip()
        if txt:
            return txt
    return ""


def _find_all_elements(root: ET.Element, local_name: str) -> list[ET.Element]:
    return [el for el in root.iter() if _local(el.tag) == local_name]


def _parse_dec(raw: str) -> Decimal | None:
    """Parse strictly finite ASCII `xs:decimal` monetary value (blocks NaN, Infinity, 1e99999)."""
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or not s.isascii() or not AMOUNT_RE.match(s):
        return None
    try:
        d = Decimal(s)
    except (InvalidOperation, ValueError):
        return None
    if not d.is_finite():
        return None
    return d


def _norm_rate(raw: str) -> Decimal | None:
    d = _parse_dec(raw)
    if d is None:
        return None
    return d.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _round2_modes(d: Decimal) -> tuple[Decimal, Decimal]:
    return (
        d.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP),
        d.quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN),
    )


def _check_xml_tree_bounds(root: ET.Element) -> None:
    """Enforce bounded element count and depth to defeat billion-node / deep-nesting DoS."""
    stack: list[tuple[ET.Element, int]] = [(root, 1)]
    count = 0
    while stack:
        el, depth = stack.pop()
        count += 1
        if count > MAX_XML_ELEMENTS:
            raise ERechnungValidationError(
                "unsafe_xml",
                "XML überschreitet die maximal zulässige Elementanzahl (DoS-Schutz).",
            )
        if depth > MAX_XML_DEPTH:
            raise ERechnungValidationError(
                "unsafe_xml",
                "XML überschreitet die maximal zulässige Verschachtelungstiefe (DoS-Schutz).",
            )
        for child in el:
            stack.append((child, depth + 1))


def extract_xml_from_pdf_bytes(pdf_bytes: bytes) -> str | None:
    """Extract embedded Factur-X / ZUGFeRD / XRechnung XML from PDF streams in O(N) with zip-bomb cap."""
    # First check uncompressed XML markers inside PDF (handles UBL Invoice/CreditNote & CII incl. newline tags)
    markers_and_ends: tuple[tuple[bytes, tuple[bytes, ...]], ...] = (
        (b"<rsm:CrossIndustryInvoice", (b"</rsm:CrossIndustryInvoice>",)),
        (b"<CrossIndustryInvoice", (b"</CrossIndustryInvoice>",)),
        (b"<ubl:Invoice", (b"</ubl:Invoice>",)),
        (b"<Invoice ", (b"</Invoice>",)),
        (b"<Invoice\n", (b"</Invoice>",)),
        (b"<Invoice\r", (b"</Invoice>",)),
        (b"<Invoice>", (b"</Invoice>",)),
        (b"<ubl:CreditNote", (b"</ubl:CreditNote>",)),
        (b"<cn:CreditNote", (b"</cn:CreditNote>",)),
        (b"<CreditNote ", (b"</CreditNote>",)),
        (b"<CreditNote\n", (b"</CreditNote>",)),
        (b"<CreditNote\r", (b"</CreditNote>",)),
        (b"<CreditNote>", (b"</CreditNote>",)),
    )
    for m, end_tags in markers_and_ends:
        idx = pdf_bytes.find(m)
        if idx != -1:
            # Include preceding <?xml ...?> prolog within 160 bytes if present for encoding fidelity
            prolog_idx = pdf_bytes.rfind(b"<?xml", max(0, idx - 160), idx)
            start_idx = prolog_idx if prolog_idx != -1 else idx
            for et in end_tags:
                end = pdf_bytes.find(et, idx)
                if end != -1:
                    if (end + len(et) - start_idx) > MAX_XML_BYTES:
                        raise ERechnungValidationError("payload_too_large", "Eingebettetes XML überschreitet das 2-MB-Limit.")
                    return decode_xml_bytes(pdf_bytes[start_idx : end + len(et)])

    # Linear O(N) scan of FlateDecode PDF streams (immune to regex ReDoS & zip bombs)
    pos = 0
    n = len(pdf_bytes)
    streams_checked = 0
    total_decompressed = 0
    xml_tokens = (b"CrossIndustryInvoice", b":Invoice", b"<Invoice", b"CreditNote")

    while pos < n and streams_checked < MAX_PDF_STREAMS:
        s_idx = pdf_bytes.find(b"stream", pos)
        if s_idx == -1:
            break
        after_kw = s_idx + 6
        if after_kw < n and pdf_bytes[after_kw : after_kw + 2] == b"\r\n":
            data_start = after_kw + 2
        elif after_kw < n and pdf_bytes[after_kw : after_kw + 1] == b"\n":
            data_start = after_kw + 1
        else:
            pos = after_kw
            continue

        e_idx = pdf_bytes.find(b"endstream", data_start)
        if e_idx == -1:
            break
        pos = e_idx + 9
        streams_checked += 1

        raw_stream = pdf_bytes[data_start:e_idx]
        if raw_stream.endswith(b"\r\n"):
            raw_stream = raw_stream[:-2]
        elif raw_stream.endswith(b"\n"):
            raw_stream = raw_stream[:-1]

        if not raw_stream or len(raw_stream) > MAX_XML_BYTES:
            continue

        remaining_budget = MAX_PDF_DECOMPRESSED_BUDGET - total_decompressed
        if remaining_budget <= 0:
            raise ERechnungValidationError(
                "payload_too_large",
                "PDF überschreitet das Dekompressions-Limit (Zip-Bomb-Schutz blockiert).",
            )
        stream_cap = min(MAX_XML_BYTES + 1, remaining_budget + 1)
        try:
            decomp = zlib.decompressobj()
            decompressed = decomp.decompress(raw_stream, stream_cap)
        except Exception:
            continue

        total_decompressed += len(decompressed)
        truncated = (len(decompressed) > MAX_XML_BYTES) or bool(decomp.unconsumed_tail)
        looks_xml = any(tok in decompressed for tok in xml_tokens)
        if looks_xml:
            if truncated or len(decompressed) > MAX_XML_BYTES:
                raise ERechnungValidationError(
                    "payload_too_large",
                    "Eingebetteter XML-Datenstrom überschreitet das 2-MB-Limit (Zip-Bomb-Schutz).",
                )
            return decode_xml_bytes(decompressed)
        if total_decompressed > MAX_PDF_DECOMPRESSED_BUDGET:
            raise ERechnungValidationError(
                "payload_too_large",
                "PDF überschreitet das Dekompressions-Limit (Zip-Bomb-Schutz blockiert).",
            )

    return None


def _reject_unsafe_xml(xml_text: str) -> None:
    """Scan the ENTIRE XML payload (not just a prefix) to block XXE, DTD, & billion-laughs."""
    if "\x00" in xml_text:
        raise ERechnungValidationError(
            "unsafe_xml",
            "XML enthält unzulässige Null-Bytes (Sicherheitsprüfung blockiert).",
        )
    if UNSAFE_XML_DECL_RE.search(xml_text):
        raise ERechnungValidationError(
            "unsafe_xml",
            "XML enthält unzulässige DOCTYPE-/ENTITY-Deklarationen (XXE-Schutz blockiert).",
        )


def _classify_profile(spec_id: str, syntax: str) -> str:
    s = (spec_id or "").lower()
    if "xrechnung" in s:
        if "3.0" in s:
            return f"XRechnung 3.0 ({syntax})"
        if "2." in s:
            return f"XRechnung 2.x ({syntax})"
        return f"XRechnung ({syntax})"
    if "factur-x" in s or "zugferd" in s:
        if "extended" in s:
            return f"ZUGFeRD / Factur-X EXTENDED ({syntax})"
        if "en16931" in s or "comfort" in s:
            return f"ZUGFeRD / Factur-X EN 16931 ({syntax})"
        if "basic" in s:
            return f"ZUGFeRD / Factur-X BASIC ({syntax})"
        return f"ZUGFeRD / Factur-X ({syntax})"
    if "peppol" in s:
        return f"Peppol BIS Billing 3.0 ({syntax})"
    if "en16931" in s:
        return f"EN 16931 Core ({syntax})"
    return f"{syntax} (Profil nicht eindeutig deklariert)"


def validate_erechnung_payload(raw_input: str | bytes) -> dict[str, Any]:
    """Deterministically validate an XRechnung (UBL/CII) XML or ZUGFeRD PDF payload."""
    source_kind = "xml"
    if isinstance(raw_input, bytes):
        if is_pdf_payload(raw_input):
            if len(raw_input) > MAX_PDF_UPLOAD_BYTES:
                raise ERechnungValidationError("payload_too_large", "ZUGFeRD-PDF überschreitet das 6-MB-Limit.")
            source_kind = "zugferd-pdf"
            extracted = extract_xml_from_pdf_bytes(raw_input)
            if not extracted:
                raise ERechnungValidationError(
                    "no_embedded_xml",
                    "Kein eingebettetes ZUGFeRD-/Factur-X-/XRechnung-XML im PDF gefunden (normales PDF ist keine E-Rechnung nach EN 16931!).",
                )
            xml_text = extracted
            if len(xml_text.encode("utf-8")) > MAX_XML_BYTES:
                raise ERechnungValidationError("payload_too_large", "Eingebettetes XML überschreitet das 2-MB-Limit.")
        else:
            if len(raw_input) > MAX_XML_BYTES:
                raise ERechnungValidationError("payload_too_large", "XML-Datei überschreitet das 2-MB-Limit.")
            xml_text = decode_xml_bytes(raw_input)
    else:
        xml_text = raw_input
        if len(xml_text.encode("utf-8")) > MAX_XML_BYTES:
            raise ERechnungValidationError("payload_too_large", "XML überschreitet das 2-MB-Limit.")
        xml_text = normalize_xml_prolog_to_utf8(xml_text)

    if not xml_text or not xml_text.startswith("<"):
        raise ERechnungValidationError(
            "invalid_xml",
            "Bitte gültiges XRechnung-/ZUGFeRD-XML einfügen oder eine ZUGFeRD-PDF-Datei hochladen.",
        )

    _reject_unsafe_xml(xml_text)

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ERechnungValidationError("xml_syntax_error", f"XML-Syntaxfehler: {exc}") from exc

    _check_xml_tree_bounds(root)

    root_local = _local(root.tag)
    findings: list[dict[str, str]] = []

    def add_finding(rule_id: str, severity: str, bt: str, title: str, remediation: str) -> None:
        findings.append(
            {
                "ruleId": rule_id,
                "severity": severity,
                "businessTerm": bt,
                "title": title,
                "remediation": remediation,
            }
        )

    syntax = "UNKNOWN"
    spec_id = ""
    invoice_id = ""
    issue_date = ""
    type_code = ""
    currency = ""
    buyer_ref = ""
    seller_name = ""
    seller_vat = ""
    seller_country = ""
    seller_email = ""
    seller_street = ""
    seller_postal = ""
    seller_city = ""
    buyer_name = ""
    buyer_country = ""
    buyer_street = ""
    buyer_postal = ""
    buyer_city = ""
    due_date = ""
    payment_terms = ""
    iban = ""
    has_payment_means = False
    has_seller_contact = False
    seller_endpoint = ""
    buyer_endpoint = ""
    line_ext_raw = ""
    allow_total_raw = ""
    charge_total_raw = ""
    prepaid_raw = ""
    rounding_raw = ""
    net_raw = ""
    tax_raw = ""
    gross_raw = ""
    payable_raw = ""
    invalid_unit_codes: list[str] = []
    line_count = 0
    line_sum = Decimal("0")
    invalid_line_amounts = 0
    parsed_lines: list[dict[str, Any]] = []
    line_vat_items: list[tuple[str, Decimal | None, Decimal | None]] = []
    doc_allowance_charges: list[tuple[bool, str, Decimal | None, Decimal | None]] = []
    tax_subtotals: list[tuple[str, Decimal | None, Decimal | None, Decimal | None]] = []

    if root_local in ("Invoice", "CreditNote"):
        syntax = "UBL 2.1"
        spec_id = _find_text(root, ["CustomizationID"])
        invoice_id = _find_text(root, ["ID"])
        issue_date = _find_text(root, ["IssueDate"])
        due_date = _find_text(root, ["DueDate"])
        payment_terms = _find_text(root, ["PaymentTerms", "Note"])
        type_code = _find_text(root, ["InvoiceTypeCode"]) or _find_text(root, ["CreditNoteTypeCode"])
        currency = _find_text(root, ["DocumentCurrencyCode"])
        buyer_ref = _find_text(root, ["BuyerReference"])
        seller_name = (
            _find_text(root, ["AccountingSupplierParty", "Party", "PartyLegalEntity", "RegistrationName"])
            or _find_text(root, ["AccountingSupplierParty", "Party", "PartyName", "Name"])
        )
        seller_vat = _find_text(root, ["AccountingSupplierParty", "Party", "PartyTaxScheme", "CompanyID"])
        seller_street = _find_text(root, ["AccountingSupplierParty", "Party", "PostalAddress", "StreetName"])
        seller_postal = _find_text(root, ["AccountingSupplierParty", "Party", "PostalAddress", "PostalZone"])
        seller_city = _find_text(root, ["AccountingSupplierParty", "Party", "PostalAddress", "CityName"])
        seller_country = _find_text(
            root, ["AccountingSupplierParty", "Party", "PostalAddress", "Country", "IdentificationCode"]
        )
        seller_email = _find_text(root, ["AccountingSupplierParty", "Party", "Contact", "ElectronicMail"]) or _find_text(
            root, ["AccountingSupplierParty", "Party", "EndpointID"]
        )
        for sup in _find_all_elements(root, "AccountingSupplierParty"):
            if _find_all_elements(sup, "Contact"):
                has_seller_contact = True
                break
        buyer_name = (
            _find_text(root, ["AccountingCustomerParty", "Party", "PartyLegalEntity", "RegistrationName"])
            or _find_text(root, ["AccountingCustomerParty", "Party", "PartyName", "Name"])
        )
        buyer_street = _find_text(root, ["AccountingCustomerParty", "Party", "PostalAddress", "StreetName"])
        buyer_postal = _find_text(root, ["AccountingCustomerParty", "Party", "PostalAddress", "PostalZone"])
        buyer_city = _find_text(root, ["AccountingCustomerParty", "Party", "PostalAddress", "CityName"])
        buyer_country = _find_text(
            root, ["AccountingCustomerParty", "Party", "PostalAddress", "Country", "IdentificationCode"]
        )
        iban = _find_text(root, ["PaymentMeans", "PayeeFinancialAccount", "ID"])
        has_payment_means = bool(_find_all_elements(root, "PaymentMeans"))
        seller_endpoint = _find_text(root, ["AccountingSupplierParty", "Party", "EndpointID"])
        buyer_endpoint = _find_text(root, ["AccountingCustomerParty", "Party", "EndpointID"])
        line_ext_raw = _find_text(root, ["LegalMonetaryTotal", "LineExtensionAmount"])
        allow_total_raw = _find_text(root, ["LegalMonetaryTotal", "AllowanceTotalAmount"])
        charge_total_raw = _find_text(root, ["LegalMonetaryTotal", "ChargeTotalAmount"])
        prepaid_raw = _find_text(root, ["LegalMonetaryTotal", "PrepaidAmount"])
        rounding_raw = _find_text(root, ["LegalMonetaryTotal", "PayableRoundingAmount"])
        net_raw = _find_text(root, ["LegalMonetaryTotal", "TaxExclusiveAmount"])
        tax_raw = _find_text(root, ["TaxTotal", "TaxAmount"])
        gross_raw = _find_text(root, ["LegalMonetaryTotal", "TaxInclusiveAmount"])
        payable_raw = _find_text(root, ["LegalMonetaryTotal", "PayableAmount"])

        for child in root:
            ctag = _local(child.tag)
            if ctag == "AllowanceCharge":
                ind_raw = _find_text(child, ["ChargeIndicator"]).strip().lower()
                if ind_raw in ("true", "1"):
                    is_chg = True
                elif ind_raw in ("false", "0"):
                    is_chg = False
                else:
                    continue
                ac_cat = _find_text(child, ["TaxCategory", "ID"]).strip().upper()
                ac_rate = _norm_rate(_find_text(child, ["TaxCategory", "Percent"]))
                ac_amt = _parse_dec(_find_text(child, ["Amount"]))
                doc_allowance_charges.append((is_chg, ac_cat, ac_rate, ac_amt))
            elif ctag == "TaxTotal":
                for sub in child:
                    if _local(sub.tag) == "TaxSubtotal":
                        st_cat = _find_text(sub, ["TaxCategory", "ID"]).strip().upper()
                        st_rate = _norm_rate(_find_text(sub, ["TaxCategory", "Percent"]))
                        st_taxable = _parse_dec(_find_text(sub, ["TaxableAmount"]))
                        st_tax = _parse_dec(_find_text(sub, ["TaxAmount"]))
                        tax_subtotals.append((st_cat, st_rate, st_taxable, st_tax))

        lines = _find_all_elements(root, "InvoiceLine") or _find_all_elements(root, "CreditNoteLine")
        line_count = len(lines)
        for idx, ln in enumerate(lines, start=1):
            ln_total_raw = _find_text(ln, ["LineExtensionAmount"])
            amt = _parse_dec(ln_total_raw)
            if amt is not None:
                line_sum += amt
            elif ln_total_raw:
                invalid_line_amounts += 1
            ln_cat = _find_text(ln, ["Item", "ClassifiedTaxCategory", "ID"]).strip().upper()
            ln_rate_raw = _find_text(ln, ["Item", "ClassifiedTaxCategory", "Percent"])
            line_vat_items.append((ln_cat, _norm_rate(ln_rate_raw), amt))
            if idx <= 100:
                ln_id = _find_text(ln, ["ID"]) or str(idx)
                ln_name = _find_text(ln, ["Item", "Name"]) or _find_text(ln, ["Item", "Description"]) or f"Position {ln_id}"
                qty_el = next((c for c in ln if _local(c.tag) in ("InvoicedQuantity", "CreditedQuantity")), None)
                ln_qty = (qty_el.text or "").strip() if qty_el is not None else ""
                ln_unit = (qty_el.attrib.get("unitCode") or "") if qty_el is not None else ""
                ln_price = _find_text(ln, ["Price", "PriceAmount"])
                ln_tax = ln_rate_raw
                parsed_lines.append(
                    {
                        "id": ln_id,
                        "name": ln_name[:160],
                        "quantity": ln_qty or None,
                        "unit": ln_unit or None,
                        "unitPrice": ln_price or None,
                        "taxPercent": ln_tax or None,
                        "lineTotal": str(amt) if amt is not None else (ln_total_raw or None),
                    }
                )

    elif root_local == "CrossIndustryInvoice":
        syntax = "UN/CEFACT CII"
        spec_id = _find_text(
            root, ["ExchangedDocumentContext", "GuidelineSpecifiedDocumentContextParameter", "ID"]
        )
        invoice_id = _find_text(root, ["ExchangedDocument", "ID"])
        type_code = _find_text(root, ["ExchangedDocument", "TypeCode"])
        issue_date = _find_text(root, ["ExchangedDocument", "IssueDateTime", "DateTimeString"])
        tx = next((c for c in root if _local(c.tag) == "SupplyChainTradeTransaction"), None)
        if tx is not None:
            buyer_ref = _find_text(tx, ["ApplicableHeaderTradeAgreement", "BuyerReference"])
            seller_name = _find_text(tx, ["ApplicableHeaderTradeAgreement", "SellerTradeParty", "Name"])
            seller_vat = _find_text(
                tx, ["ApplicableHeaderTradeAgreement", "SellerTradeParty", "SpecifiedTaxRegistration", "ID"]
            )
            seller_street = _find_text(tx, ["ApplicableHeaderTradeAgreement", "SellerTradeParty", "PostalTradeAddress", "LineOne"])
            seller_postal = _find_text(tx, ["ApplicableHeaderTradeAgreement", "SellerTradeParty", "PostalTradeAddress", "PostcodeCode"])
            seller_city = _find_text(tx, ["ApplicableHeaderTradeAgreement", "SellerTradeParty", "PostalTradeAddress", "CityName"])
            seller_country = _find_text(
                tx, ["ApplicableHeaderTradeAgreement", "SellerTradeParty", "PostalTradeAddress", "CountryID"]
            )
            seller_email = _find_text(
                tx,
                ["ApplicableHeaderTradeAgreement", "SellerTradeParty", "DefinedTradeContact", "EmailURIUniversalCommunication", "URIID"],
            ) or _find_text(
                tx, ["ApplicableHeaderTradeAgreement", "SellerTradeParty", "URIUniversalCommunication", "URIID"]
            )
            seller_endpoint = _find_text(
                tx, ["ApplicableHeaderTradeAgreement", "SellerTradeParty", "URIUniversalCommunication", "URIID"]
            )
            buyer_endpoint = _find_text(
                tx, ["ApplicableHeaderTradeAgreement", "BuyerTradeParty", "URIUniversalCommunication", "URIID"]
            )
            for stp in _find_all_elements(tx, "SellerTradeParty"):
                if _find_all_elements(stp, "DefinedTradeContact"):
                    has_seller_contact = True
                    break
            buyer_name = _find_text(tx, ["ApplicableHeaderTradeAgreement", "BuyerTradeParty", "Name"])
            buyer_street = _find_text(tx, ["ApplicableHeaderTradeAgreement", "BuyerTradeParty", "PostalTradeAddress", "LineOne"])
            buyer_postal = _find_text(tx, ["ApplicableHeaderTradeAgreement", "BuyerTradeParty", "PostalTradeAddress", "PostcodeCode"])
            buyer_city = _find_text(tx, ["ApplicableHeaderTradeAgreement", "BuyerTradeParty", "PostalTradeAddress", "CityName"])
            buyer_country = _find_text(
                tx, ["ApplicableHeaderTradeAgreement", "BuyerTradeParty", "PostalTradeAddress", "CountryID"]
            )
            currency = _find_text(tx, ["ApplicableHeaderTradeSettlement", "InvoiceCurrencyCode"])
            due_date = _find_text(tx, ["ApplicableHeaderTradeSettlement", "SpecifiedTradePaymentTerms", "DueDateDateTime", "DateTimeString"])
            payment_terms = _find_text(tx, ["ApplicableHeaderTradeSettlement", "SpecifiedTradePaymentTerms", "Description"])
            iban = _find_text(
                tx,
                ["ApplicableHeaderTradeSettlement", "SpecifiedTradeSettlementPaymentMeans", "PayeePartyCreditorFinancialAccount", "IBANID"],
            )
            has_payment_means = bool(_find_all_elements(tx, "SpecifiedTradeSettlementPaymentMeans"))
            summ = ["ApplicableHeaderTradeSettlement", "SpecifiedTradeSettlementHeaderMonetarySummation"]
            line_ext_raw = _find_text(tx, summ + ["LineTotalAmount"])
            allow_total_raw = _find_text(tx, summ + ["AllowanceTotalAmount"])
            charge_total_raw = _find_text(tx, summ + ["ChargeTotalAmount"])
            prepaid_raw = _find_text(tx, summ + ["TotalPrepaidAmount"])
            rounding_raw = _find_text(tx, summ + ["RoundingAmount"])
            net_raw = _find_text(tx, summ + ["TaxBasisTotalAmount"])
            tax_raw = _find_text(tx, summ + ["TaxTotalAmount"])
            gross_raw = _find_text(tx, summ + ["GrandTotalAmount"])
            payable_raw = _find_text(tx, summ + ["DuePayableAmount"])

            hdr_settle = next((c for c in tx if _local(c.tag) == "ApplicableHeaderTradeSettlement"), None)
            if hdr_settle is not None:
                for child in hdr_settle:
                    ctag = _local(child.tag)
                    if ctag == "SpecifiedTradeAllowanceCharge":
                        ind_raw = _find_text(child, ["ChargeIndicator", "Indicator"]).strip().lower()
                        if ind_raw in ("true", "1"):
                            is_chg = True
                        elif ind_raw in ("false", "0"):
                            is_chg = False
                        else:
                            continue
                        ac_cat = _find_text(child, ["CategoryTradeTax", "CategoryCode"]).strip().upper()
                        ac_rate = _norm_rate(_find_text(child, ["CategoryTradeTax", "RateApplicablePercent"]))
                        ac_amt = _parse_dec(_find_text(child, ["ActualAmount"]))
                        doc_allowance_charges.append((is_chg, ac_cat, ac_rate, ac_amt))
                    elif ctag == "ApplicableTradeTax":
                        st_cat = _find_text(child, ["CategoryCode"]).strip().upper()
                        st_rate = _norm_rate(_find_text(child, ["RateApplicablePercent"]))
                        st_taxable = _parse_dec(_find_text(child, ["BasisAmount"]))
                        st_tax = _parse_dec(_find_text(child, ["CalculatedAmount"]))
                        tax_subtotals.append((st_cat, st_rate, st_taxable, st_tax))

            lines = [c for c in tx if _local(c.tag) == "IncludedSupplyChainTradeLineItem"]
            line_count = len(lines)
            for idx, ln in enumerate(lines, start=1):
                ln_total_raw = _find_text(
                    ln, ["SpecifiedLineTradeSettlement", "SpecifiedTradeSettlementLineMonetarySummation", "LineTotalAmount"]
                )
                amt = _parse_dec(ln_total_raw)
                if amt is not None:
                    line_sum += amt
                elif ln_total_raw:
                    invalid_line_amounts += 1
                ln_cat = _find_text(ln, ["SpecifiedLineTradeSettlement", "ApplicableTradeTax", "CategoryCode"]).strip().upper()
                ln_rate_raw = _find_text(ln, ["SpecifiedLineTradeSettlement", "ApplicableTradeTax", "RateApplicablePercent"])
                line_vat_items.append((ln_cat, _norm_rate(ln_rate_raw), amt))
                if idx <= 100:
                    ln_id = _find_text(ln, ["AssociatedDocumentLineDocument", "LineID"]) or str(idx)
                    ln_name = _find_text(ln, ["SpecifiedTradeProduct", "Name"]) or f"Position {ln_id}"
                    qty_el = None
                    for el in ln.iter():
                        if _local(el.tag) == "BilledQuantity":
                            qty_el = el
                            break
                    ln_qty = (qty_el.text or "").strip() if qty_el is not None else ""
                    ln_unit = (qty_el.attrib.get("unitCode") or "") if qty_el is not None else ""
                    ln_price = _find_text(ln, ["SpecifiedLineTradeAgreement", "NetPriceProductTradePrice", "ChargeAmount"])
                    ln_tax = ln_rate_raw
                    parsed_lines.append(
                        {
                            "id": ln_id,
                            "name": ln_name[:160],
                            "quantity": ln_qty or None,
                            "unit": ln_unit or None,
                            "unitPrice": ln_price or None,
                            "taxPercent": ln_tax or None,
                            "lineTotal": str(amt) if amt is not None else (ln_total_raw or None),
                        }
                    )
    else:
        raise ERechnungValidationError(
            "unsupported_root",
            f"Unbekanntes XML-Wurzelelement <{root_local}>. Erwartet: UBL Invoice/CreditNote oder CII CrossIndustryInvoice (EN 16931).",
        )

    profile = _classify_profile(spec_id, syntax)
    is_xrechnung = "xrechnung" in (spec_id or "").lower()

    # Core EN 16931 / XRechnung 3.0 Business Rule Checks
    if not spec_id:
        add_finding("BR-01", "critical", "BT-24", "Fehlende Spezifikationskennung (CustomizationID / Guideline ID)", "EN 16931 / XRechnung 3.0 URN im Dokumentkontext setzen.")
    elif is_xrechnung and XRECHNUNG_PATCH_URN_RE.search(spec_id):
        add_finding(
            "BR-DE-21",
            "critical",
            "BT-24",
            f"Ungültige XRechnung-Spezifikationskennung '{spec_id.strip()[:80]}' (Patch-Version statt xrechnung_3.0)",
            "Exakte URN 'urn:cen.eu:en16931:2017#compliant#urn:xeinkauf.de:kosit:xrechnung_3.0' ohne Patch-Suffix (.2) verwenden.",
        )
    if not invoice_id:
        add_finding("BR-02", "critical", "BT-1", "Fehlende Rechnungsnummer", "Eindeutige Rechnungsnummer (BT-1) angeben.")
    if not issue_date:
        add_finding("BR-03", "critical", "BT-2", "Fehlendes Rechnungsdatum", "Ausstellungsdatum (BT-2) im Format YYYY-MM-DD (UBL) oder YYYYMMDD (CII) angeben.")
    elif not _is_valid_calendar_date(issue_date):
        add_finding("BR-03-FMT", "serious", "BT-2", f"Ungültiges Kalenderdatum: '{issue_date[:32]}'", "Gültiges ASCII-Datum im Format ISO-8601 (YYYY-MM-DD) bzw. CII Format-Code 102 (YYYYMMDD) verwenden.")
    if due_date and not _is_valid_calendar_date(due_date):
        add_finding("BR-09-DATE", "serious", "BT-9", f"Ungültiges Fälligkeitsdatum: '{due_date[:32]}'", "Gültiges ASCII-Kalenderdatum für das Fälligkeitsdatum (BT-9) verwenden.")
    if not type_code:
        add_finding("BR-04", "critical", "BT-3", "Fehlender Rechnungsart-Code", "UNCL1001-Code setzen (z. B. 380 = Handelsrechnung, 381 = Gutschrift).")
    elif is_xrechnung and type_code.strip() not in XRECHNUNG_ALLOWED_TYPE_CODES:
        add_finding(
            "BR-DE-17",
            "serious",
            "BT-3",
            f"Unzulässiger Rechnungsart-Code '{type_code.strip()[:16]}' für XRechnung (BR-DE-17)",
            "Zulässigen XRechnung-Code verwenden (326, 380, 381, 384, 389, 875, 876 oder 877 — für reguläre Rechnungen 380).",
        )
    if not currency or not CURRENCY_RE.match(currency.strip()):
        add_finding("BR-05", "critical", "BT-5", "Fehlende oder ungültige Währung", "ISO-4217-Währungscode setzen (z. B. EUR).")
    if not seller_name:
        add_finding("BR-06", "critical", "BT-27", "Fehlender Name des Verkäufers / Rechnungsstellers", "Vollständigen Firmennamen des Lieferanten (BT-27) eintragen.")
    if not buyer_name:
        add_finding("BR-07", "critical", "BT-44", "Fehlender Name des Käufers / Rechnungsempfängers", "Vollständigen Firmennamen des Leistungsempfängers (BT-44) eintragen.")
    if not seller_country or not COUNTRY_RE.match(seller_country.strip()):
        add_finding("BR-09", "serious", "BT-40", "Fehlender oder ungültiger Ländercode des Verkäufers", "ISO-3166-1-Alpha-2 Ländercode (z. B. DE) in der Verkäuferadresse angeben.")
    if not buyer_country or not COUNTRY_RE.match(buyer_country.strip()):
        add_finding("BR-11", "serious", "BT-55", "Fehlender oder ungültiger Ländercode des Käufers", "ISO-3166-1-Alpha-2 Ländercode (z. B. DE) in der Käuferadresse angeben.")
    if not seller_vat:
        add_finding("BR-DE-16", "serious", "BT-31/BT-32", "Fehlende USt-IdNr. oder Steuernummer des Verkäufers", "Nach § 14 UStG und BR-DE-16 muss BT-31 (USt-IdNr.) oder BT-32 (Steuernummer) angegeben werden.")
    else:
        sv_clean = re.sub(r"\s+", "", seller_vat).upper()
        # Validate EU VAT ID syntax when it is not a numeric/slash German Steuernummer (BT-32)
        if not re.match(r"^[0-9/\-.]{6,20}$", sv_clean):
            if sv_clean.startswith("DE"):
                if not re.match(r"^DE[0-9]{9}$", sv_clean):
                    add_finding(
                        "BR-CO-09",
                        "serious",
                        "BT-31",
                        f"Ungültiges Format der deutschen USt-IdNr. '{sv_clean[:24]}' (BR-CO-09)",
                        "Deutsche USt-IdNr. (BT-31) im Format 'DE' + genau 9 Ziffern (z. B. DE123456789) ohne Leerzeichen angeben.",
                    )
            elif not re.match(r"^[A-Z]{2}[A-Z0-9+*]{2,12}$", sv_clean) or not any(ch.isdigit() for ch in sv_clean[2:]):
                add_finding(
                    "BR-CO-09",
                    "serious",
                    "BT-31",
                    f"Ungültige EU-USt-IdNr. '{sv_clean[:24]}' (BR-CO-09)",
                    "USt-IdNr. (BT-31) mit gültigem ISO-3166-1-Alpha-2 Länderpräfix und gültiger Kennziffer (z. B. DE123456789, ATU12345678) angeben.",
                )
    if is_xrechnung and not has_payment_means:
        add_finding(
            "BR-DE-1",
            "serious",
            "BG-16 / BT-81",
            "Fehlende Zahlungsanweisungen (PaymentMeans / BG-16)",
            "In XRechnung muss mindestens eine Zahlungsanweisung (BG-16 mit PaymentMeansCode, z. B. 58 = SEPA-Überweisung) angegeben werden.",
        )
    if is_xrechnung and not has_seller_contact:
        add_finding(
            "BR-DE-2",
            "serious",
            "BG-6",
            "Fehlende Verkäufer-Kontaktgruppe (Contact / BG-6)",
            "XRechnung verlangt in BR-DE-2 die Kontaktgruppe BG-6 (Name, Telefonnummer und E-Mail-Adresse des Verkäufers).",
        )
    if is_xrechnung and not buyer_ref:
        add_finding("BR-DE-15", "serious", "BT-10", "Fehlende Leitweg-ID / Käuferreferenz (BuyerReference)", "Für XRechnung (insb. B2G / öffentliche Auftraggeber) ist BT-10 Pflicht.")
    if is_xrechnung and has_seller_contact and not seller_email:
        add_finding("BR-DE-02", "moderate", "BT-43", "Fehlende Kontakt-E-Mail des Verkäufers", "XRechnung verlangt in BR-DE-2 eine Verkäufer-Kontakt-E-Mail (BT-43).")
    if syntax == "UBL 2.1":
        empty_tags = [_local(el.tag) for el in root.iter() if len(el) == 0 and not (el.text or "").strip()]
        if empty_tags:
            sample_tags = ", ".join(f"<{t}>" for t in empty_tags[:4])
            add_finding(
                "PEPPOL-EN16931-R008",
                "serious",
                "XML-Struktur",
                f"Leere XML-Elemente gefunden ({sample_tags}) — verletzt PEPPOL-EN16931-R008",
                "Alle leeren XML-Tags (ohne Textinhalt und ohne Kindelemente) vor dem Export vollständig aus dem Dokument entfernen.",
            )
    if line_count == 0:
        add_finding("BR-16", "critical", "BG-25", "Keine Rechnungspositionen vorhanden", "Mindestens eine Rechnungsposition (InvoiceLine / IncludedSupplyChainTradeLineItem) muss enthalten sein.")
    if invalid_line_amounts > 0:
        add_finding("BR-LINE-FMT", "serious", "BT-131", f"{invalid_line_amounts} Rechnungsposition(en) mit ungültigem Betragsformat", "Endliche Dezimalzahlen (xs:decimal mit Punkt, z. B. 149.00) verwenden.")

    bad_unit_map = {
        "STUECK": "H87 oder C62",
        "STÜCK": "H87 oder C62",
        "STK": "H87 oder C62",
        "ST": "H87 oder C62",
        "PCS": "H87 oder C62",
        "STD": "HUR",
        "STUNDE": "HUR",
        "STUNDEN": "HUR",
        "HOURS": "HUR",
        "TAG": "DAY",
        "TAGE": "DAY",
        "MONAT": "MON",
        "MONATE": "MON",
        "PAUSCHAL": "LS oder C62",
        "PAUSCHALE": "LS oder C62",
        "EURO": "C62",
        "EUR": "C62",
    }
    for ln_item in parsed_lines:
        u_raw = (ln_item.get("unit") or "").strip().upper()
        if u_raw and u_raw in bad_unit_map:
            invalid_unit_codes.append(u_raw)
    if invalid_unit_codes:
        first_bad = invalid_unit_codes[0]
        add_finding(
            "UNCL-REC20",
            "serious",
            "BT-130",
            f"Ungültiger Mengeneinheiten-Code '{first_bad}' (kein UN/ECE Rec 20 Code)",
            f"Freitext-Einheiten wie '{first_bad}' werden von KoSIT/DATEV abgelehnt. Offiziellen UN/ECE Rec 20 Code verwenden (z. B. {bad_unit_map[first_bad]}).",
        )

    if iban and not _iban_mod97_valid(iban):
        add_finding("IBAN-MOD97", "critical", "BT-84", "Ungültige IBAN-Prüfziffer (BT-84, ISO-13616 Mod-97 fehlgeschlagen)", "IBAN auf Zahlendreher prüfen (ISO-13616 Mod-97-Prüfung fehlgeschlagen).")

    line_ext_d = _parse_dec(line_ext_raw) if line_ext_raw else None
    allow_total_d = _parse_dec(allow_total_raw) if allow_total_raw else Decimal("0")
    charge_total_d = _parse_dec(charge_total_raw) if charge_total_raw else Decimal("0")
    prepaid_d = _parse_dec(prepaid_raw) if prepaid_raw else Decimal("0")
    rounding_d = _parse_dec(rounding_raw) if rounding_raw else Decimal("0")
    net_d = _parse_dec(net_raw)
    tax_parsed = _parse_dec(tax_raw) if tax_raw else Decimal("0")
    gross_d = _parse_dec(gross_raw)
    payable_d = _parse_dec(payable_raw)
    has_full_structure = (line_ext_d is not None) or bool(tax_subtotals)

    if is_xrechnung and has_full_structure and not seller_endpoint:
        add_finding(
            "PEPPOL-EN16931-R020",
            "serious",
            "BT-34",
            "Fehlende elektronische Adresse des Verkäufers (BT-34 EndpointID / URIID)",
            "In XRechnung 3.0 / Peppol BIS 3.0 muss der Verkäufer eine elektronische Adresse (BT-34, z. B. <cbc:EndpointID schemeID=\"EM\">rechnung@firma.de</cbc:EndpointID>) angeben.",
        )
    if is_xrechnung and has_full_structure and not buyer_endpoint:
        add_finding(
            "PEPPOL-EN16931-R010",
            "serious",
            "BT-49",
            "Fehlende elektronische Adresse des Käufers (BT-49 EndpointID / URIID)",
            "In XRechnung 3.0 / Peppol BIS 3.0 muss der Käufer eine elektronische Adresse (BT-49, z. B. <cbc:EndpointID schemeID=\"EM\">eingang@kunde.de</cbc:EndpointID>) angeben.",
        )
    if has_full_structure and payable_d is not None and payable_d > Decimal("0") and not due_date and not payment_terms:
        add_finding(
            "BR-CO-25",
            "serious",
            "BT-9 / BT-20",
            "Fehlendes Fälligkeitsdatum (BT-9) oder Zahlungsbedingungen (BT-20) bei positivem Zahlbetrag (BR-CO-25)",
            "Bei einem fälligen Betrag > 0,00 € muss gemäß BR-CO-25 entweder das Fälligkeitsdatum (BT-9 DueDate) oder ein Zahlungstext (BT-20 PaymentTerms/Note) angegeben werden.",
        )

    if tax_raw and tax_parsed is None:
        add_finding("BR-12-TAX", "critical", "BT-110", "Ungültiges Betragsformat für Umsatzsteuer (BT-110)", "Gültige endliche Dezimalzahl (xs:decimal, z. B. 28.31) angeben.")
    tax_d = tax_parsed if tax_parsed is not None else Decimal("0")

    if net_d is None or gross_d is None or payable_d is None:
        add_finding("BR-12", "critical", "BT-109/112/115", "Fehlende oder ungültige Summenfelder (Netto, Brutto oder Zahlbetrag)", "LegalMonetaryTotal / TradeSettlementHeaderMonetarySummation vollständig mit endlichen Dezimalzahlen befüllen.")
    else:
        if (net_d + tax_d) != gross_d:
            add_finding(
                "BR-CO-15",
                "critical",
                "BT-112",
                "Rechenfehler (BR-CO-15): Steuerbemessungsgrundlage (BT-109) + Umsatzsteuer (BT-110) ≠ Bruttobetrag (BT-112)",
                "Summe aus Steuerbemessungsgrundlage (BT-109) und Umsatzsteuer (BT-110) muss exakt dem Bruttobetrag (BT-112) entsprechen.",
            )
        if line_ext_d is not None and allow_total_d is not None and charge_total_d is not None:
            expected_net = line_ext_d - allow_total_d + charge_total_d
            if expected_net != net_d:
                add_finding(
                    "BR-CO-13",
                    "critical",
                    "BT-109",
                    "Netto-Summenfehler (BR-CO-13): Gesamtnetto (BT-109) ≠ Positionssumme (BT-106) − Nachlässe (BT-107) + Zuschläge (BT-108)",
                    "BT-109 (TaxExclusiveAmount / TaxBasisTotalAmount) muss exakt aus BT-106 − BT-107 + BT-108 berechnet werden.",
                )
        if prepaid_d is not None and rounding_d is not None:
            expected_payable = gross_d - prepaid_d + rounding_d
            if expected_payable != payable_d:
                add_finding(
                    "BR-CO-16",
                    "critical",
                    "BT-115",
                    "Zahlbetragsfehler (BR-CO-16): Fälliger Betrag (BT-115) ≠ Bruttobetrag (BT-112) − Vorauszahlung (BT-113) + Rundung (BT-114)",
                    "BT-115 (PayableAmount / DuePayableAmount) muss exakt BT-112 − BT-113 + BT-114 entsprechen.",
                )
        if tax_subtotals and all(st_tax is not None for _c, _r, _b, st_tax in tax_subtotals):
            sub_tax_sum = sum((st_tax for _c, _r, _b, st_tax in tax_subtotals if st_tax is not None), Decimal("0"))
            if sub_tax_sum != tax_d:
                add_finding(
                    "BR-CO-14",
                    "critical",
                    "BT-110",
                    "USt.-Summenfehler (BR-CO-14): Gesamt-USt. (BT-110) ≠ Summe der USt.-Aufschlüsselungen (BT-117)",
                    "Die Gesamt-Umsatzsteuer (BT-110 TaxTotal/TaxAmount) muss exakt der Summe aller TaxSubtotal/TaxAmount-Werte (BT-117) entsprechen.",
                )
        if line_count > 0 and line_ext_d is not None and line_sum != line_ext_d:
            add_finding(
                "BR-CO-10",
                "critical",
                "BT-106",
                "Summenfehler (BR-CO-10): Summe der Positions-Nettobeträge (BT-131) ≠ Kopfsumme BT-106",
                "Die Summe aller Positions-Nettobeträge (BT-131) muss exakt mit LineExtensionAmount / LineTotalAmount (BT-106) übereinstimmen.",
            )
        elif line_count > 0 and line_ext_d is None and line_sum > Decimal("0") and abs(line_sum - net_d) > Decimal("0.05"):
            add_finding(
                "BR-CO-10",
                "serious",
                "BT-106",
                "Abweichung zwischen Summe der Positions-Nettobeträge (BT-131) und Netto-Gesamtsumme (BT-109)",
                "Prüfen, ob Zu-/Abschläge auf Dokumentebene korrekt als AllowanceCharge ausgewiesen sind.",
            )

    # EN 16931 BG-23 VAT breakdown checks (BR-S-08, BR-S-09, BR-CO-17) — zero invoice amounts in findings!
    if tax_subtotals:
        s_lines_complete = all(r is not None and amt is not None for c, r, amt in line_vat_items if c == "S")
        s_ac_complete = all(r is not None and amt is not None for _chg, c, r, amt in doc_allowance_charges if c == "S")
        s_sub_by_rate: dict[Decimal, Decimal] = {}
        br_s08_fired = False
        br_s09_fired = False
        br_co17_fired = False
        for st_cat, st_rate, st_taxable, st_tax in tax_subtotals:
            if st_rate is None or st_taxable is None:
                continue
            if st_cat == "S":
                s_sub_by_rate[st_rate] = s_sub_by_rate.get(st_rate, Decimal("0")) + st_taxable
            if st_tax is not None:
                exp_hu, exp_he = _round2_modes(st_taxable * st_rate / Decimal("100"))
                act_q = st_tax.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                if act_q not in (exp_hu, exp_he):
                    if not br_co17_fired:
                        add_finding(
                            "BR-CO-17",
                            "critical",
                            "BT-117",
                            "Steuerbetragsfehler (BR-CO-17): USt.-Betrag der Aufschlüsselung (BT-117) ≠ Bemessungsgrundlage (BT-116) × Steuersatz (BT-119)",
                            "Den Steuerbetrag (BT-117) je USt.-Aufschlüsselung (BG-23) kaufmännisch gerundet aus der korrigierten Bemessungsgrundlage (BT-116) und dem Steuersatz (BT-119) berechnen.",
                        )
                        br_co17_fired = True
                    if st_cat == "S" and not br_s09_fired:
                        add_finding(
                            "BR-S-09",
                            "critical",
                            "BT-117",
                            "Steuerbetragsfehler Kategorie 'S' (BR-S-09): USt.-Betrag (BT-117) entspricht nicht BT-116 × BT-119 / 100",
                            "Für die USt.-Aufschlüsselung der Kategorie 'S' den Steuerbetrag (BT-117) exakt aus der Bemessungsgrundlage (BT-116) mal Steuersatz (BT-119) durch 100 (gerundet auf zwei Nachkommastellen) berechnen.",
                        )
                        br_s09_fired = True
        if s_sub_by_rate and s_lines_complete and s_ac_complete and not br_s08_fired:
            for rate_q, actual_basis in s_sub_by_rate.items():
                expected_basis = sum(
                    (amt for c, r, amt in line_vat_items if c == "S" and r == rate_q and amt is not None),
                    Decimal("0"),
                )
                expected_basis += sum(
                    (amt for is_chg, c, r, amt in doc_allowance_charges if is_chg and c == "S" and r == rate_q and amt is not None),
                    Decimal("0"),
                )
                expected_basis -= sum(
                    (amt for is_chg, c, r, amt in doc_allowance_charges if (not is_chg) and c == "S" and r == rate_q and amt is not None),
                    Decimal("0"),
                )
                exp_hu, exp_he = _round2_modes(expected_basis)
                act_q = actual_basis.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                if act_q not in (exp_hu, exp_he):
                    add_finding(
                        "BR-S-08",
                        "critical",
                        "BT-116",
                        "Bemessungsgrundlagen-Fehler Kategorie 'S' (BR-S-08): Steuerbemessungsgrundlage (BT-116) ≠ Summe BT-131 + Zuschläge (BG-21) − Nachlässe (BG-20)",
                        "In der USt.-Aufschlüsselung (BG-23) der Kategorie 'S' alle Dokument-Nachlässe (BG-20) abziehen und Dokument-Zuschläge (BG-21) hinzurechnen, sodass BT-116 exakt zur Netto-Steuerbasis passt.",
                    )
                    br_s08_fired = True
                    break

    crit = sum(1 for f in findings if f["severity"] == "critical")
    ser = sum(1 for f in findings if f["severity"] == "serious")
    mod = sum(1 for f in findings if f["severity"] == "moderate")
    score = max(0, 100 - crit * 22 - ser * 10 - mod * 4)
    grade = "A+" if score >= 95 else ("A" if score >= 88 else ("B" if score >= 75 else ("C" if score >= 60 else ("D" if score >= 45 else "F"))))
    valid_en16931 = crit == 0 and ser == 0

    return {
        "tool": "erechnung-check",
        "sourceKind": source_kind,
        "syntax": syntax,
        "profile": profile,
        "specificationId": spec_id or None,
        "validEn16931": valid_en16931,
        "complianceStatus": "VALID_EN16931" if valid_en16931 else ("WARNINGS" if crit == 0 else "INVALID"),
        "score": score,
        "grade": grade,
        "summary": {
            "invoiceNumber": invoice_id or None,
            "issueDate": issue_date or None,
            "dueDate": due_date or None,
            "paymentTerms": payment_terms or None,
            "typeCode": type_code or None,
            "currency": currency or None,
            "buyerReference": buyer_ref or None,
            "sellerName": seller_name or None,
            "sellerAddress": ", ".join(p for p in [seller_street, f"{seller_postal} {seller_city}".strip(), seller_country] if p) or None,
            "sellerVatId": seller_vat or None,
            "sellerCountry": seller_country or None,
            "buyerName": buyer_name or None,
            "buyerAddress": ", ".join(p for p in [buyer_street, f"{buyer_postal} {buyer_city}".strip(), buyer_country] if p) or None,
            "buyerCountry": buyer_country or None,
            "iban": iban or None,
            "ibanValid": _iban_mod97_valid(iban) if iban else None,
            "lineCount": line_count,
            "netAmount": str(net_d) if net_d is not None else None,
            "taxAmount": str(tax_d) if (net_d is not None and tax_parsed is not None) else None,
            "grossAmount": str(gross_d) if gross_d is not None else None,
            "payableAmount": str(payable_d) if payable_d is not None else None,
        },
        "lines": parsed_lines,
        "findingCount": len(findings),
        "criticalCount": crit,
        "seriousCount": ser,
        "findings": findings,
    }
