#!/usr/bin/env python3
"""Shopify ScriptTag Rescue & Customer Events Web Pixel Converter (March 1, 2027 Cutoff).

Strict invariants:
- Reuses `barrierpulse.fetcher.fetch_public_page` (DNS off-loop via `asyncio.to_thread`,
  IP-pinned requests, per-hop redirect SSRF validation, streaming byte cap).
- Strictly read-only public storefront GET (zero credentials, zero cookies, zero writes).
- Honest separation: tracking pixels -> sandboxed Shopify Customer Events Web Pixel JS
  (`analytics.subscribe` + `init.customerPrivacy` Consent Mode v2); UI widgets (chat,
  popups, reviews) -> Theme App Embed migration guidance (Web Pixels run in a Worker sandbox
  with no DOM access).
- CWE-1236 formula-injection-safe CSV & HTML-escaped printable A4 Migration Report.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import html
import io
import json
import re
import urllib.parse
import zipfile
from dataclasses import dataclass
from typing import Any

import httpx

from barrierpulse.fetcher import fetch_public_page
from barrierpulse.security import (
    InvalidDomainError,
    SSRFBlockedError,
    validate_public_url,
)

CUTOFF_DATE = dt.date(2027, 3, 1)
MAX_STOREFRONT_BYTES = 1_500_000  # 1.5 MB streaming cap
DEFAULT_FETCH_TIMEOUT_S = 6.0

_ASYNCLOAD_URLS_RE = re.compile(
    r"var\s+urls\s*=\s*\[(.*?)\]\s*;",
    re.DOTALL | re.IGNORECASE,
)
_QUOTED_URL_RE = re.compile(
    r'"((?:https?:)?\\?/\\?/[^"]+)"|\'((?:https?:)?\\?/\\?/[^\']+)\'',
    re.IGNORECASE,
)
_SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*(['"])([^'"]+)\1[^>]*>""",
    re.IGNORECASE,
)
_INLINE_SCRIPT_RE = re.compile(r"""<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script>""", re.DOTALL | re.IGNORECASE)
_SHOPIFY_SHOP_RE = re.compile(r"""Shopify\.shop\s*=\s*['"]([a-zA-Z0-9.-]+\.myshopify\.com)['"]""", re.IGNORECASE)

_META_ID_RE = re.compile(r"""fbq\(\s*['"]init['"]\s*,\s*['"](\d{8,20})['"]""", re.IGNORECASE)
_GA4_ID_RE = re.compile(r"""(?:['"?&=:])(G-[A-Z0-9]{6,14})(?=['"&/\s<>)\\]|$)""")
_GADS_ID_RE = re.compile(r"""(?:['"?&=:])(AW-\d{6,14})(?=['"&/\s<>)\\]|$)""")
_GTM_ID_RE = re.compile(r"""(?:['"?&=:])(GTM-[A-Z0-9]{4,12})(?=['"&/\s<>)\\]|$)""")
_TIKTOK_ID_RE = re.compile(r"""ttq\.load\(\s*['"]([A-Z0-9]{10,30})['"]""", re.IGNORECASE)
_PINTEREST_ID_RE = re.compile(r"""pintrk\(\s*['"]load['"]\s*,\s*['"](\d{8,20})['"]""", re.IGNORECASE)
_SNAP_ID_RE = re.compile(r"""snaptr\(\s*['"]init['"]\s*,\s*['"]([0-9a-f-]{32,40})['"]""", re.IGNORECASE)
_KLAVIYO_ID_RE = re.compile(r"""company_id=([A-Za-z0-9]{5,12})""", re.IGNORECASE)
_UET_ID_RE = re.compile(r"""ti\s*:\s*['"](\d{6,12})['"]""", re.IGNORECASE)

_VENDOR_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "key": "meta_pixel",
        "label": "Meta / Facebook Pixel",
        "kind": "tracking_pixel",
        "risk": "CRITICAL",
        "patterns": ("connect.facebook.net", "fbevents.js", "facebook-pixel", "fbq("),
        "replacement": "Customer Events Web Pixel (`analytics.subscribe` + Meta CAPI / Sales Channel)",
    },
    {
        "key": "ga4_gads",
        "label": "Google Ads / GA4 / GTM",
        "kind": "tracking_pixel",
        "risk": "CRITICAL",
        "patterns": ("googletagmanager.com", "gtag(", "google-analytics.com", "googleadservices.com"),
        "replacement": "Google & YouTube App or Consent-Gated Web Pixel (Consent Mode v2)",
    },
    {
        "key": "tiktok_pixel",
        "label": "TikTok Pixel",
        "kind": "tracking_pixel",
        "risk": "CRITICAL",
        "patterns": ("analytics.tiktok.com", "ttq.load(", "ttq.track("),
        "replacement": "TikTok Sales Channel or Customer Events Web Pixel (`CompletePayment`)",
    },
    {
        "key": "pinterest_tag",
        "label": "Pinterest Tag",
        "kind": "tracking_pixel",
        "risk": "CRITICAL",
        "patterns": ("s.pinimg.com/ct/", "pintrk("),
        "replacement": "Pinterest App or Customer Events Web Pixel (`checkout`)",
    },
    {
        "key": "snap_pixel",
        "label": "Snapchat Pixel",
        "kind": "tracking_pixel",
        "risk": "CRITICAL",
        "patterns": ("sc-static.net/scevent", "snaptr("),
        "replacement": "Snapchat Ads App or Customer Events Web Pixel (`PURCHASE`)",
    },
    {
        "key": "bing_uet",
        "label": "Microsoft Advertising UET",
        "kind": "tracking_pixel",
        "risk": "CRITICAL",
        "patterns": ("bat.bing.com", "uetq"),
        "replacement": "Customer Events Web Pixel (`uetq.push('event', 'purchase', ...)`)",
    },
    {
        "key": "linkedin_insight",
        "label": "LinkedIn Insight Tag",
        "kind": "tracking_pixel",
        "risk": "CRITICAL",
        "patterns": ("snap.licdn.com", "_linkedin_partner_id"),
        "replacement": "Customer Events Web Pixel (`lintrk('track', ...)`)",
    },
    {
        "key": "reddit_pixel",
        "label": "Reddit Pixel",
        "kind": "tracking_pixel",
        "risk": "CRITICAL",
        "patterns": ("redditstatic.com/ads/pixel", "rdt('init'"),
        "replacement": "Customer Events Web Pixel (`rdt('track', 'Purchase', ...)`)",
    },
    {
        "key": "klaviyo",
        "label": "Klaviyo Onsite / Tracking",
        "kind": "hybrid_tracking",
        "risk": "HIGH",
        "patterns": ("static.klaviyo.com", "klaviyo.js", "_learnq"),
        "replacement": "Klaviyo App Embed (forms) + Klaviyo Customer Events Web Pixel (checkout events)",
    },
    {
        "key": "omnisend",
        "label": "Omnisend Tracking / Forms",
        "kind": "hybrid_tracking",
        "risk": "HIGH",
        "patterns": ("omnisrc.com", "omnisend"),
        "replacement": "Omnisend Theme App Embed + Customer Events Pixel",
    },
    {
        "key": "hotjar",
        "label": "Hotjar Session / Heatmap",
        "kind": "ui_or_analytics",
        "risk": "HIGH",
        "patterns": ("static.hotjar.com", "hj("),
        "replacement": "Hotjar / Contentsquare App Embed (Theme Editor; no DOM in Web Pixel sandbox)",
    },
    {
        "key": "clarity",
        "label": "Microsoft Clarity",
        "kind": "ui_or_analytics",
        "risk": "HIGH",
        "patterns": ("clarity.ms/tag", "clarity("),
        "replacement": "Clarity Theme App Embed (session replay requires DOM outside Web Pixel worker)",
    },
    {
        "key": "yotpo",
        "label": "Yotpo Reviews / Loyalty",
        "kind": "ui_widget",
        "risk": "HIGH",
        "patterns": ("staticw2.yotpo.com", "yotpo"),
        "replacement": "Yotpo Theme App Embed / App Blocks (UI widget cannot run in Web Pixel)",
    },
    {
        "key": "judgeme",
        "label": "Judge.me Product Reviews",
        "kind": "ui_widget",
        "risk": "HIGH",
        "patterns": ("cdn.judge.me", "judge.me"),
        "replacement": "Judge.me Theme App Embed (Theme Editor -> App embeds)",
    },
    {
        "key": "loox",
        "label": "Loox Photo Reviews",
        "kind": "ui_widget",
        "risk": "HIGH",
        "patterns": ("loox.io",),
        "replacement": "Loox Theme App Embed (disable legacy ScriptTag injection)",
    },
    {
        "key": "privy",
        "label": "Privy Popups / Email",
        "kind": "ui_widget",
        "risk": "HIGH",
        "patterns": ("widget.privy.com", "privy.com"),
        "replacement": "Privy Theme App Embed (Online Store -> Themes -> App embeds)",
    },
    {
        "key": "gorgias",
        "label": "Gorgias Chat Widget",
        "kind": "ui_widget",
        "risk": "HIGH",
        "patterns": ("config.gorgias.chat", "gorgias.chat"),
        "replacement": "Gorgias Theme App Embed (requires DOM; do NOT paste into Customer Events)",
    },
    {
        "key": "tidio",
        "label": "Tidio Live Chat",
        "kind": "ui_widget",
        "risk": "HIGH",
        "patterns": ("code.tidio.co",),
        "replacement": "Tidio Theme App Embed (requires DOM)",
    },
    {
        "key": "zendesk",
        "label": "Zendesk Web Widget",
        "kind": "ui_widget",
        "risk": "HIGH",
        "patterns": ("static.zdassets.com",),
        "replacement": "Zendesk Theme App Embed or Custom Theme Liquid snippet",
    },
    {
        "key": "luckyorange",
        "label": "Lucky Orange Heatmaps",
        "kind": "ui_widget",
        "risk": "HIGH",
        "patterns": ("tools.luckyorange.com", "luckyorange"),
        "replacement": "Lucky Orange Theme App Embed",
    },
    {
        "key": "recharge",
        "label": "Recharge Subscriptions",
        "kind": "ui_widget",
        "risk": "HIGH",
        "patterns": ("static.rechargecdn.com", "rechargeassets"),
        "replacement": "Recharge Theme App Embed + Checkout UI Extensions",
    },
    {
        "key": "rebuy",
        "label": "Rebuy Smart Cart / Upsell",
        "kind": "ui_widget",
        "risk": "HIGH",
        "patterns": ("cdn.rebuyengine.com", "rebuyengine"),
        "replacement": "Rebuy Theme App Embed (verify cart drawer app block active)",
    },
    {
        "key": "smile",
        "label": "Smile.io Loyalty Launcher",
        "kind": "ui_widget",
        "risk": "HIGH",
        "patterns": ("js.smile.io", "smile.io"),
        "replacement": "Smile.io Theme App Embed",
    },
    {
        "key": "signifyd",
        "label": "Signifyd Fraud Protection",
        "kind": "ui_or_analytics",
        "risk": "HIGH",
        "patterns": ("cdn-scripts.signifyd.com", "signifyd.com"),
        "replacement": "Signifyd Shopify App Embed / Server-Side Webhook Integration (Checkout Extensibility)",
    },
    {
        "key": "klevu",
        "label": "Klevu Smart Search & Merchandising",
        "kind": "ui_widget",
        "risk": "HIGH",
        "patterns": ("js.klevu.com", "klevu.com"),
        "replacement": "Klevu Theme App Embed / App Blocks (requires DOM; do NOT paste into Web Pixel)",
    },
    {
        "key": "glosku",
        "label": "GLOSKU Cross-Border Client",
        "kind": "ui_widget",
        "risk": "HIGH",
        "patterns": ("a.glosku.com", "glosku.com"),
        "replacement": "GLOSKU Theme App Embed or server-side catalog/checkout API integration",
    },
    {
        "key": "refersion",
        "label": "Refersion Affiliate Tracking",
        "kind": "tracking_pixel",
        "risk": "CRITICAL",
        "patterns": ("cdn.refersion.com", "refersion.com"),
        "replacement": "Refersion Customer Events Web Pixel (`checkout_completed` + orderId dedup)",
    },
    {
        "key": "yottaa",
        "label": "Yottaa eCommerce Acceleration",
        "kind": "ui_or_analytics",
        "risk": "HIGH",
        "patterns": ("rapid-cdn.yottaa.com", "yottaa.com"),
        "replacement": "Yottaa Theme App Embed / CDN integration (remove legacy ScriptTag loader)",
    },
    {
        "key": "attentive",
        "label": "Attentive SMS & Onsite Tag",
        "kind": "hybrid_tracking",
        "risk": "HIGH",
        "patterns": ("cdn.attn.tv", "attn.tv", "attentivemobile.com"),
        "replacement": "Attentive Theme App Embed (popups) + Attentive Customer Events Web Pixel (checkout events)",
    },
)

_VENDOR_BY_KEY = {v["key"]: v for v in _VENDOR_CATALOG}


@dataclass(frozen=True)
class DetectedScriptItem:
    source: str  # "asyncload_scripttag" | "script_src" | "inline_legacy"
    vendor_key: str
    vendor_label: str
    kind: str  # "tracking_pixel" | "hybrid_tracking" | "ui_widget" | "ui_or_analytics"
    risk: str  # "CRITICAL" | "HIGH" | "MODERATE"
    url_or_snippet: str
    replacement: str

    def to_dict(self) -> dict[str, str]:
        return {
            "source": self.source,
            "vendorKey": self.vendor_key,
            "vendorLabel": self.vendor_label,
            "kind": self.kind,
            "risk": self.risk,
            "target": self.url_or_snippet,
            "replacement": self.replacement,
        }


def csv_cell(value: Any) -> str:
    """Neutralize CSV formula injection (CWE-1236) for Excel/Sheets safety."""
    text = str(value if value is not None else "")
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def days_until_cutoff(today: dt.date | None = None) -> int:
    ref = today or dt.datetime.now(dt.timezone.utc).date()
    return (CUTOFF_DATE - ref).days


def normalize_shopify_store_url(raw_input: str) -> str:
    """Validate and normalize a storefront URL to canonical HTTPS root."""
    cleaned = (raw_input or "").strip()
    if not cleaned or len(cleaned) > 255:
        raise InvalidDomainError("Please enter a valid Shopify store domain (e.g. brand.myshopify.com or example.com).")
    if any(ch in cleaned for ch in ("\r", "\n", "\x00", " ", "\t")):
        raise InvalidDomainError("Store domain must not contain whitespace or control characters.")
    lower = cleaned.lower()
    if lower.startswith(("http://", "ftp://", "file://", "javascript:", "data:")):
        raise InvalidDomainError("Only public HTTPS storefront domains are allowed.")
    candidate = cleaned if lower.startswith("https://") else f"https://{cleaned}"
    parsed = urllib.parse.urlsplit(candidate)
    if parsed.scheme != "https" or not parsed.hostname:
        raise InvalidDomainError("Invalid HTTPS storefront URL.")
    if parsed.username or parsed.password:
        raise InvalidDomainError("URLs with embedded credentials are not allowed.")
    if parsed.port not in (None, 443):
        raise InvalidDomainError("Non-standard ports are not allowed.")
    # Restrict path to storefront root so callers cannot pivot to arbitrary endpoints.
    host = parsed.hostname.strip(".").lower()
    if "." not in host or len(host) < 4:
        raise InvalidDomainError("Store domain must include a valid TLD (e.g. store.com).")
    canonical = f"https://{host}/"
    # Pre-validate syntactically; DNS validation runs off-loop inside fetcher.
    validate_public_url(canonical, resolve_dns=False)
    return canonical


def _unescape_js_url(raw: str) -> str:
    text = raw.replace("\\/", "/").replace("\\u0026", "&").replace("\\u003d", "=").strip()
    if text.startswith("//"):
        text = "https:" + text
    return text[:300]


def _classify_target(text: str) -> dict[str, Any]:
    low = text.lower()
    for vendor in _VENDOR_CATALOG:
        if any(pat in low for pat in vendor["patterns"]):
            return vendor
    return {
        "key": "unknown_scripttag",
        "label": "Third-Party Shopify App ScriptTag",
        "kind": "ui_or_analytics",
        "risk": "HIGH",
        "replacement": "Check app vendor docs: switch tracking to Web Pixel or UI widget to Theme App Embed",
    }


def _extract_pixel_ids(html_text: str) -> dict[str, str]:
    ids: dict[str, str] = {}
    for key, pat in (
        ("meta_pixel", _META_ID_RE),
        ("ga4", _GA4_ID_RE),
        ("gads", _GADS_ID_RE),
        ("gtm", _GTM_ID_RE),
        ("tiktok_pixel", _TIKTOK_ID_RE),
        ("pinterest_tag", _PINTEREST_ID_RE),
        ("snap_pixel", _SNAP_ID_RE),
        ("klaviyo", _KLAVIYO_ID_RE),
        ("bing_uet", _UET_ID_RE),
    ):
        m = pat.search(html_text)
        if m:
            ids[key] = m.group(1)
    return ids


def analyze_storefront_html(
    html_text: str,
    final_url: str,
    *,
    today: dt.date | None = None,
) -> dict[str, Any]:
    """Deterministically extract Shopify `asyncLoad` ScriptTags and legacy inline pixels."""
    low = html_text.lower()
    parsed_final = urllib.parse.urlsplit(final_url)
    domain = (parsed_final.hostname or "").lower()
    shop_match = _SHOPIFY_SHOP_RE.search(html_text)
    myshopify_domain = shop_match.group(1).lower() if shop_match else (domain if domain.endswith(".myshopify.com") else "")

    shopify_signals = sum(
        1
        for flag in (
            "cdn.shopify.com" in low,
            "shopify.shop" in low,
            "window.shopify" in low,
            "shopify-section" in low,
            "asyncLoad" in html_text or "asyncload" in low,
            bool(myshopify_domain),
        )
        if flag
    )
    is_shopify = shopify_signals >= 2 or bool(myshopify_domain)
    has_web_pixels_manager = ("web-pixels-manager" in low) or ("webpixelsmanager" in low) or ("trekkie" in low)

    items: list[DetectedScriptItem] = []
    seen_targets: set[str] = set()

    # 1. Primary March-1-2027 kill surface: Shopify `asyncLoad` `var urls = [...]`
    asyncload_urls: list[str] = []
    for block_match in _ASYNCLOAD_URLS_RE.finditer(html_text):
        block = block_match.group(1)
        for qm in _QUOTED_URL_RE.finditer(block):
            url = _unescape_js_url(qm.group(1) or qm.group(2))
            if url and url not in seen_targets:
                seen_targets.add(url)
                asyncload_urls.append(url)
                v = _classify_target(url)
                items.append(
                    DetectedScriptItem(
                        source="asyncload_scripttag",
                        vendor_key=v["key"],
                        vendor_label=v["label"],
                        kind=v["kind"],
                        risk=v["risk"],
                        url_or_snippet=url,
                        replacement=v["replacement"],
                    )
                )

    # 2. Known external `<script src="...">` legacy tracking/widget tags
    for sm in _SCRIPT_SRC_RE.finditer(html_text):
        src = _unescape_js_url(sm.group(2))
        if not src or src in seen_targets:
            continue
        if "cdn.shopify.com" in src.lower() or domain and urllib.parse.urlsplit(src).hostname == domain:
            continue
        v = _classify_target(src)
        if v["key"] == "unknown_scripttag":
            continue
        seen_targets.add(src)
        items.append(
            DetectedScriptItem(
                source="script_src",
                vendor_key=v["key"],
                vendor_label=v["label"],
                kind=v["kind"],
                risk="CRITICAL" if v["kind"] == "tracking_pixel" else "MODERATE",
                url_or_snippet=src,
                replacement=v["replacement"],
            )
        )

    # 3. Inline hardcoded theme scripts (`fbq(`, `gtag(`, `ttq.load(`, etc.)
    inline_blob = "\n".join(m.group(1) for m in _INLINE_SCRIPT_RE.finditer(html_text))
    found_vendor_keys = {it.vendor_key for it in items}
    for vendor in _VENDOR_CATALOG:
        if vendor["key"] in found_vendor_keys:
            continue
        if vendor["kind"] not in ("tracking_pixel", "hybrid_tracking"):
            continue
        if any(pat in inline_blob.lower() for pat in vendor["patterns"]):
            sig = f"inline:{vendor['key']}"
            if sig in seen_targets:
                continue
            seen_targets.add(sig)
            items.append(
                DetectedScriptItem(
                    source="inline_legacy",
                    vendor_key=vendor["key"],
                    vendor_label=vendor["label"],
                    kind=vendor["kind"],
                    risk="CRITICAL" if vendor["kind"] == "tracking_pixel" else "MODERATE",
                    url_or_snippet=f"Inline theme snippet ({vendor['patterns'][0]})",
                    replacement=vendor["replacement"],
                )
            )

    pixel_ids = _extract_pixel_ids(html_text)
    critical_count = sum(1 for x in items if x.risk == "CRITICAL")
    high_count = sum(1 for x in items if x.risk == "HIGH")
    moderate_count = sum(1 for x in items if x.risk == "MODERATE")

    penalty = critical_count * 24 + high_count * 12 + moderate_count * 6
    score = max(0, min(100, 100 - penalty))
    if not is_shopify:
        grade, status_label = "N/A", "NON_SHOPIFY"
    elif critical_count > 0 or len(asyncload_urls) >= 3:
        grade, status_label = ("F" if score < 40 else "D"), "RED"
    elif high_count > 0 or moderate_count > 0:
        grade, status_label = ("C" if score < 80 else "B"), "AMBER"
    else:
        grade, status_label = "A", "GREEN"

    vendor_keys = sorted({x.vendor_key for x in items})
    preview_js = generate_web_pixel_js(
        domain=domain or "your-store.myshopify.com",
        vendor_keys=vendor_keys,
        pixel_ids=pixel_ids,
        preview_only=True,
    )
    days_left = days_until_cutoff(today)

    return {
        "domain": domain,
        "finalUrl": final_url,
        "myshopifyDomain": myshopify_domain,
        "isShopifyStore": is_shopify,
        "shopifySignals": shopify_signals,
        "hasWebPixelsManager": has_web_pixels_manager,
        "cutoffDate": CUTOFF_DATE.isoformat(),
        "daysRemaining": days_left,
        "survivalScore": score if is_shopify else None,
        "grade": grade,
        "status": status_label,
        "counts": {
            "total": len(items),
            "asyncLoadScriptTags": len(asyncload_urls),
            "critical": critical_count,
            "high": high_count,
            "moderate": moderate_count,
            "trackingPixels": sum(1 for x in items if x.kind in ("tracking_pixel", "hybrid_tracking")),
            "uiWidgets": sum(1 for x in items if x.kind in ("ui_widget", "ui_or_analytics")),
        },
        "detectedPixelIds": pixel_ids,
        "findings": [x.to_dict() for x in items],
        "webPixelPreviewJs": preview_js,
        "disclaimer": (
            "Read-only public storefront scan. Verify private/authenticated checkout & Thank-You "
            "scripts inside Shopify Admin -> Settings -> Customer Events."
        ),
    }


def _safe_js_id(raw: str, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "", raw or "")
    return cleaned or fallback


def generate_web_pixel_js(
    *,
    domain: str,
    vendor_keys: list[str],
    pixel_ids: dict[str, str],
    preview_only: bool = False,
) -> str:
    """Emit sandboxed Shopify Customer Events Web Pixel JS (Consent Mode v2 gated)."""
    safe_domain = re.sub(r"[^a-zA-Z0-9.-]", "", domain or "store.myshopify.com")
    keys = set(vendor_keys)
    # Include core Meta + GA4 blocks when generating a universal pack with no detected tracking keys.
    has_meta = "meta_pixel" in keys or not keys
    has_ga4 = "ga4_gads" in keys or not keys
    has_tiktok = "tiktok_pixel" in keys
    has_pinterest = "pinterest_tag" in keys
    has_snap = "snap_pixel" in keys
    has_klaviyo = "klaviyo" in keys
    has_uet = "bing_uet" in keys
    has_linkedin = "linkedin_insight" in keys
    has_reddit = "reddit_pixel" in keys

    meta_id = _safe_js_id(pixel_ids.get("meta_pixel", ""), "REPLACE_WITH_META_PIXEL_ID")
    ga4_id = _safe_js_id(pixel_ids.get("ga4", ""), "REPLACE_WITH_GA4_MEASUREMENT_ID")
    gads_id = _safe_js_id(pixel_ids.get("gads", ""), "REPLACE_WITH_GADS_ID")
    tiktok_id = _safe_js_id(pixel_ids.get("tiktok_pixel", ""), "REPLACE_WITH_TIKTOK_PIXEL_ID")
    pin_id = _safe_js_id(pixel_ids.get("pinterest_tag", ""), "REPLACE_WITH_PINTEREST_TAG_ID")
    snap_id = _safe_js_id(pixel_ids.get("snap_pixel", ""), "REPLACE_WITH_SNAP_PIXEL_ID")
    klaviyo_id = _safe_js_id(pixel_ids.get("klaviyo", ""), "REPLACE_WITH_KLAVIYO_PUBLIC_KEY")
    uet_id = _safe_js_id(pixel_ids.get("bing_uet", ""), "REPLACE_WITH_UET_TAG_ID")

    lines = [
        f"// Liebreich ScriptTag Rescue — Shopify Customer Events Web Pixel ({safe_domain})",
        "// Sandbox-safe (Web Worker): ZERO window.document / DOM mutation / legacy ScriptTag usage.",
        "// Consent Mode v2 gated via init.customerPrivacy (Shopify Customer Privacy API).",
        "const CONSENT = {",
        "  marketing: Boolean(typeof init !== 'undefined' && init?.customerPrivacy?.marketingAllowed),",
        "  analytics: Boolean(typeof init !== 'undefined' && init?.customerPrivacy?.analyticsProcessingAllowed),",
        "};",
        "if (typeof customerPrivacy !== 'undefined' && typeof customerPrivacy.subscribe === 'function') {",
        "  customerPrivacy.subscribe('visitorConsentCollected', (ev) => {",
        "    CONSENT.marketing = Boolean(ev?.customerPrivacy?.marketingAllowed);",
        "    CONSENT.analytics = Boolean(ev?.customerPrivacy?.analyticsProcessingAllowed);",
        "  });",
        "}",
        "",
        "const CONFIG = {",
        "  // Optional server-side GTM / CAPI relay endpoint (HTTPS). Leave placeholder to disable relay beacons.",
        "  // For native Meta / Google / TikTok pixels, connect the official Shopify Sales Channel apps alongside this Web Pixel.",
        "  relayEndpoint: 'REPLACE_WITH_YOUR_SGTM_OR_CAPI_RELAY_URL',",
    ]
    if has_meta:
        lines.append(f"  metaPixelId: '{meta_id}',")
    if has_ga4:
        lines.append(f"  ga4Id: '{ga4_id}',")
        if "gads" in pixel_ids or not preview_only:
            lines.append(f"  googleAdsId: '{gads_id}',")
    if has_tiktok:
        lines.append(f"  tiktokPixelId: '{tiktok_id}',")
    if has_pinterest:
        lines.append(f"  pinterestTagId: '{pin_id}',")
    if has_snap:
        lines.append(f"  snapPixelId: '{snap_id}',")
    if has_klaviyo:
        lines.append(f"  klaviyoPublicKey: '{klaviyo_id}',")
    if has_uet:
        lines.append(f"  bingUetId: '{uet_id}',")
    lines.extend(["};", ""])

    if preview_only:
        lines.extend(
            [
                "// --- PREVIEW (full multi-vendor CAPI/dedup + QA pack unlocked via €49 Migration Pack) ---",
                "analytics.subscribe('checkout_completed', (event) => {",
                "  if (!CONSENT.marketing && !CONSENT.analytics) return;",
                "  const chk = event.data.checkout;",
                "  const orderId = chk?.order?.id || chk?.token || '';",
                "  const value = Number(chk?.totalPrice?.amount || 0);",
                "  const currency = chk?.currencyCode || 'EUR';",
                "  // Send server-safe, deduplication-ready purchase payload (event_id = orderId)...",
                "  const previewPayload = { orderId, value, currency, config: Object.keys(CONFIG) };",
                "  if (previewPayload.orderId) return previewPayload;",
                "});",
            ]
        )
        return "\n".join(lines) + "\n"

    # Full production-ready Custom Web Pixel template
    lines.extend(
        [
            "const sentEventIds = new Set();",
            "function dedup(key) {",
            "  if (!key || sentEventIds.has(key)) return false;",
            "  sentEventIds.add(key);",
            "  return true;",
            "}",
            "",
            "function lineItems(checkoutOrCart) {",
            "  const raw = checkoutOrCart?.lineItems || [];",
            "  return raw.map((li) => ({",
            "    item_id: String(li?.variant?.sku || li?.variant?.id || ''),",
            "    item_name: String(li?.title || li?.variant?.product?.title || ''),",
            "    price: Number(li?.variant?.price?.amount || 0),",
            "    quantity: Number(li?.quantity || 1),",
            "  }));",
            "}",
            "",
            "function emitBeacon(url, payload) {",
            "  try {",
            "    const body = JSON.stringify(payload);",
            "    if (typeof browser?.sendBeacon === 'function') {",
            "      browser.sendBeacon(url, body);",
            "    } else if (typeof fetch === 'function') {",
            "      fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body, keepalive: true }).catch(() => {});",
            "    }",
            "  } catch (_err) {",
            "    // Never throw inside Shopify Customer Events sandbox",
            "  }",
            "}",
            "",
            "let relayWarned = false;",
            "function dispatchRelayEvent(channel, eventName, payload) {",
            "  const ep = String(CONFIG.relayEndpoint || '').trim();",
            "  if (!ep || !ep.startsWith('https://') || ep.includes('REPLACE_WITH_')) {",
            "    if (!relayWarned && typeof console !== 'undefined' && typeof console.warn === 'function') {",
            "      relayWarned = true;",
            "      console.warn('[Liebreich Web Pixel] Set CONFIG.relayEndpoint to your HTTPS sGTM/CAPI relay URL (or rely on official Shopify Sales Channels for native Meta/Google/TikTok CAPI).');",
            "    }",
            "    return false;",
            "  }",
            "  emitBeacon(ep, { channel, event: eventName, shop: (typeof init !== 'undefined' && init?.data?.shop?.myshopifyDomain) || '', timestamp: new Date().toISOString(), ...payload });",
            "  return true;",
            "}",
            "",
            "analytics.subscribe('page_viewed', (event) => {",
            "  if (!CONSENT.analytics) return;",
            "  const loc = event?.context?.document?.location?.href || '';",
            "  const title = event?.context?.document?.title || '';",
        ]
    )
    if has_ga4:
        lines.append("  dispatchRelayEvent('ga4_sgtm', 'page_view', { measurement_id: CONFIG.ga4Id, page_location: loc, page_title: title });")
    lines.extend(
        [
            "});",
            "",
            "analytics.subscribe('product_viewed', (event) => {",
            "  if (!CONSENT.analytics && !CONSENT.marketing) return;",
            "  const v = event?.data?.productVariant;",
            "  const payload = {",
            "    item_id: String(v?.sku || v?.id || ''),",
            "    item_name: String(v?.product?.title || ''),",
            "    price: Number(v?.price?.amount || 0),",
            "    currency: v?.price?.currencyCode || 'EUR',",
            "  };",
        ]
    )
    if has_klaviyo:
        lines.append("  if (CONSENT.marketing && CONFIG.klaviyoPublicKey && !CONFIG.klaviyoPublicKey.startsWith('REPLACE_WITH_')) {")
        lines.append("    emitBeacon(`https://a.klaviyo.com/client/events/?company_id=${encodeURIComponent(CONFIG.klaviyoPublicKey)}`, {")
        lines.append("      data: { type: 'event', attributes: { metric: { data: { type: 'metric', attributes: { name: 'Viewed Product' } } }, properties: payload } }")
        lines.append("    });")
        lines.append("  }")
    if has_ga4:
        lines.append("  if (CONSENT.analytics) dispatchRelayEvent('ga4_sgtm', 'view_item', { measurement_id: CONFIG.ga4Id, items: [payload] });")
    lines.extend(
        [
            "});",
            "",
            "analytics.subscribe('product_added_to_cart', (event) => {",
            "  if (!CONSENT.marketing && !CONSENT.analytics) return;",
            "  const cl = event?.data?.cartLine;",
            "  const payload = {",
            "    item_id: String(cl?.merchandise?.sku || cl?.merchandise?.id || ''),",
            "    quantity: Number(cl?.quantity || 1),",
            "    value: Number(cl?.cost?.totalAmount?.amount || 0),",
            "    currency: cl?.cost?.totalAmount?.currencyCode || 'EUR',",
            "  };",
        ]
    )
    if has_klaviyo:
        lines.append("  if (CONSENT.marketing && CONFIG.klaviyoPublicKey && !CONFIG.klaviyoPublicKey.startsWith('REPLACE_WITH_')) {")
        lines.append("    emitBeacon(`https://a.klaviyo.com/client/events/?company_id=${encodeURIComponent(CONFIG.klaviyoPublicKey)}`, {")
        lines.append("      data: { type: 'event', attributes: { metric: { data: { type: 'metric', attributes: { name: 'Added to Cart' } } }, properties: payload } }")
        lines.append("    });")
        lines.append("  }")
    if has_ga4:
        lines.append("  if (CONSENT.analytics) dispatchRelayEvent('ga4_sgtm', 'add_to_cart', { measurement_id: CONFIG.ga4Id, ...payload });")
    if has_meta:
        lines.append("  if (CONSENT.marketing) dispatchRelayEvent('meta_capi', 'AddToCart', { pixel_id: CONFIG.metaPixelId, ...payload });")
    lines.extend(
        [
            "});",
            "",
            "analytics.subscribe('checkout_started', (event) => {",
            "  if (!CONSENT.marketing && !CONSENT.analytics) return;",
            "  const chk = event?.data?.checkout;",
            "  const payload = { value: Number(chk?.totalPrice?.amount || 0), currency: chk?.currencyCode || 'EUR', items: lineItems(chk) };",
        ]
    )
    if has_ga4:
        lines.append("  if (CONSENT.analytics) dispatchRelayEvent('ga4_sgtm', 'begin_checkout', { measurement_id: CONFIG.ga4Id, ...payload });")
    if has_meta:
        lines.append("  if (CONSENT.marketing) dispatchRelayEvent('meta_capi', 'InitiateCheckout', { pixel_id: CONFIG.metaPixelId, ...payload });")
    lines.extend(
        [
            "});",
            "",
            "analytics.subscribe('checkout_completed', (event) => {",
            "  if (!CONSENT.marketing && !CONSENT.analytics) return;",
            "  const chk = event?.data?.checkout;",
            "  const orderId = String(chk?.order?.id || chk?.token || '');",
            "  if (!dedup(`purchase:${orderId}`)) return;",
            "  const value = Number(chk?.totalPrice?.amount || 0);",
            "  const currency = chk?.currencyCode || 'EUR';",
            "  const items = lineItems(chk);",
            "  const purchaseEvent = { event_id: orderId, transaction_id: orderId, value, currency, items };",
            "  // NOTE: Shopify Custom Web Pixels execute in a strict Web Worker (no DOM/window.fbq/window.gtag).",
            "  // Dispatches deduplicated payloads to CONFIG.relayEndpoint (sGTM/CAPI relay) + direct Klaviyo client event:",
        ]
    )
    if has_meta:
        lines.append("  if (CONSENT.marketing) dispatchRelayEvent('meta_capi', 'Purchase', { pixel_id: CONFIG.metaPixelId, ...purchaseEvent });")
    if has_ga4:
        lines.append("  if (CONSENT.analytics) dispatchRelayEvent('ga4_sgtm', 'purchase', { measurement_id: CONFIG.ga4Id, ...purchaseEvent });")
    if has_tiktok:
        lines.append("  if (CONSENT.marketing) dispatchRelayEvent('tiktok_events_api', 'CompletePayment', { pixel_code: CONFIG.tiktokPixelId, ...purchaseEvent });")
    if has_pinterest:
        lines.append("  if (CONSENT.marketing) dispatchRelayEvent('pinterest_capi', 'checkout', { tag_id: CONFIG.pinterestTagId, ...purchaseEvent });")
    if has_snap:
        lines.append("  if (CONSENT.marketing) dispatchRelayEvent('snap_capi', 'PURCHASE', { pixel_id: CONFIG.snapPixelId, ...purchaseEvent });")
    if has_uet:
        lines.append("  if (CONSENT.marketing) dispatchRelayEvent('bing_uet', 'purchase', { tag_id: CONFIG.bingUetId, ...purchaseEvent });")
    if has_linkedin:
        lines.append("  if (CONSENT.marketing) dispatchRelayEvent('linkedin_capi', 'conversion', purchaseEvent);")
    if has_reddit:
        lines.append("  if (CONSENT.marketing) dispatchRelayEvent('reddit_capi', 'Purchase', purchaseEvent);")
    if has_klaviyo:
        lines.append("  if (CONSENT.marketing && CONFIG.klaviyoPublicKey && !CONFIG.klaviyoPublicKey.startsWith('REPLACE_WITH_')) {")
        lines.append("    emitBeacon(`https://a.klaviyo.com/client/events/?company_id=${encodeURIComponent(CONFIG.klaviyoPublicKey)}`, {")
        lines.append("      data: { type: 'event', attributes: { metric: { data: { type: 'metric', attributes: { name: 'Placed Order' } } }, unique_id: orderId, value, properties: purchaseEvent } }")
        lines.append("    });")
        lines.append("  }")
    lines.extend(["});", ""])
    return "\n".join(lines)


def build_demo_scan_result() -> dict[str, Any]:
    """Deterministic realistic demo snapshot (zero outbound network)."""
    demo_html = """<!doctype html><html><head>
    <script>Shopify.shop = "nordic-apparel-demo.myshopify.com";</script>
    <link rel="stylesheet" href="https://cdn.shopify.com/s/files/theme.css">
    <script>
      (function() {
        var urls = [
          "https://connect.facebook.net/en_US/fbevents.js",
          "https://www.googletagmanager.com/gtag/js?id=G-DEMO2027XX",
          "https://analytics.tiktok.com/i18n/pixel/events.js",
          "https://static.klaviyo.com/onsite/js/klaviyo.js?company_id=AbCd12",
          "https://config.gorgias.chat/gorgias-chat-bundle.js",
          "https://cdn.judge.me/shopify_v2.js"
        ];
        window.addEventListener("load", function() { asyncLoad(); });
      })();
    </script>
    <script>fbq('init', '123456789012345'); gtag('config', 'AW-987654321');</script>
    </head><body class="shopify-section"></body></html>"""
    res = analyze_storefront_html(demo_html, "https://nordic-apparel-demo.myshopify.com/")
    res["isDemo"] = True
    return res


def _build_csv_inventory(scan: dict[str, Any]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["source", "vendor", "kind", "mar_1_2027_risk", "detected_url_or_snippet", "recommended_replacement"])
    for f in scan.get("findings") or []:
        writer.writerow(
            [
                csv_cell(f.get("source")),
                csv_cell(f.get("vendorLabel")),
                csv_cell(f.get("kind")),
                csv_cell(f.get("risk")),
                csv_cell(f.get("target")),
                csv_cell(f.get("replacement")),
            ]
        )
    return buf.getvalue().encode("utf-8")


def _build_checklist_md(scan: dict[str, Any], order_id: str) -> bytes:
    domain = scan.get("domain") or "your-store.myshopify.com"
    days_left = scan.get("daysRemaining")
    findings = scan.get("findings") or []
    tracking = [f for f in findings if f.get("kind") in ("tracking_pixel", "hybrid_tracking")]
    widgets = [f for f in findings if f.get("kind") in ("ui_widget", "ui_or_analytics")]
    lines = [
        f"# Shopify ScriptTag Rescue Migration Checklist — `{domain}`",
        "",
        f"- **Order ID:** `{order_id}`",
        f"- **Global Cutoff:** `2027-03-01` (**`{days_left}` days remaining**)",
        f"- **Survival Score:** `{scan.get('survivalScore')}` / 100 (`{scan.get('grade')}` · `{scan.get('status')}`)",
        f"- **Detected:** `{len(findings)}` legacy items (`{len(tracking)}` tracking/hybrid, `{len(widgets)}` UI/analytics widgets)",
        "",
        "## Step 1 — Tracking Pixels -> Shopify Customer Events (Web Pixel Sandbox)",
        "1. Open **Shopify Admin -> Settings -> Customer events -> Add custom pixel**.",
        "2. Name it `Liebreich Consent-Gated Pixel` and paste `01_customer_events_web_pixel.js`.",
        "3. Replace any `REPLACE_WITH_*` placeholders with your live Pixel / Measurement IDs.",
        "4. Under **Customer privacy**, select **Required** (Consent Mode v2 via `customerPrivacy`).",
        "5. Click **Save** -> **Connect**.",
        "",
        "## Step 2 — UI Widgets -> Theme App Embeds (NO DOM in Web Pixel Sandbox!)",
    ]
    if widgets:
        for w in widgets:
            lines.append(f"- [ ] **{w.get('vendorLabel')}** (`{w.get('risk')}`): {w.get('replacement')}")
    else:
        lines.append("- [ ] No DOM-dependent UI ScriptTags detected on storefront homepage.")
    lines.extend(
        [
            "",
            "## Step 3 — Checkout & Thank-You QA Verification",
            "- [ ] Place a 100%-discount or Shopify Bogus Gateway test order.",
            "- [ ] Confirm `checkout_completed` fires ONCE with matching `transaction_id` / `orderId`, `value`, and `currency`.",
            "- [ ] Decline marketing cookies in EU storefront banner -> verify zero marketing events fire.",
            "- [ ] Remove duplicate legacy ScriptTags / theme `fbq`/`gtag` snippets to prevent double-counting.",
            "",
            "## Hinweis (DE) — Kurz-Checkliste",
            "- tracking-relevante Pixel gehören in **Einstellungen → Kundenereignisse (Customer Events)** als Custom Web Pixel.",
            "- UI-Widgets (Chat, Bewertungen, Popups) gehören in **Onlineshop → Themes → App-Einbettungen (Theme App Embeds)**.",
            "- Vor dem **01.03.2027** einmalige Testbestellung + Consent-Banner-Prüfung durchführen.",
            "",
            "_Technical migration tooling by Liebreich Software (no legal advice)._",
        ]
    )
    return "\n".join(lines).encode("utf-8")


def _build_report_html(scan: dict[str, Any], order_id: str) -> bytes:
    domain = html.escape(str(scan.get("domain") or "your-store.myshopify.com"))
    grade = html.escape(str(scan.get("grade") or "N/A"))
    score = html.escape(str(scan.get("survivalScore") if scan.get("survivalScore") is not None else "N/A"))
    status = html.escape(str(scan.get("status") or "UNKNOWN"))
    days_left = html.escape(str(scan.get("daysRemaining") or ""))
    oid = html.escape(order_id)
    rows = []
    for f in scan.get("findings") or []:
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(f.get('risk') or ''))}</td>"
            f"<td>{html.escape(str(f.get('vendorLabel') or ''))}</td>"
            f"<td>{html.escape(str(f.get('source') or ''))}</td>"
            f"<td class='mono'>{html.escape(str(f.get('target') or ''))}</td>"
            f"<td>{html.escape(str(f.get('replacement') or ''))}</td>"
            "</tr>"
        )
    table_body = "\n".join(rows) if rows else "<tr><td colspan='5'>No legacy ScriptTags detected on public homepage.</td></tr>"
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Shopify ScriptTag Rescue Report — {domain}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; margin: 28px; background: #fff; }}
  h1 {{ font-size: 22px; margin: 0 0 6px; }}
  .meta {{ color: #475569; font-size: 13px; margin-bottom: 18px; }}
  .kpis {{ display: flex; gap: 14px; margin-bottom: 20px; }}
  .kpi {{ border: 1px solid #cbd5e1; border-radius: 10px; padding: 12px 16px; min-width: 140px; }}
  .kpi .lbl {{ font-size: 11px; text-transform: uppercase; color: #64748b; }}
  .kpi .val {{ font-size: 24px; font-weight: 700; margin-top: 2px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, monospace; word-break: break-all; font-size: 11px; }}
  .foot {{ margin-top: 22px; font-size: 11px; color: #64748b; }}
  @media print {{ body {{ margin: 12mm; }} }}
</style></head>
<body>
  <h1>Shopify ScriptTag Rescue — March 1, 2027 Migration Report</h1>
  <div class="meta">Store: <strong>{domain}</strong> · Order: <code>{oid}</code> · Generated by Liebreich Software</div>
  <div class="kpis">
    <div class="kpi"><div class="lbl">Survival Score</div><div class="val">{score} / 100</div></div>
    <div class="kpi"><div class="lbl">Grade / Status</div><div class="val">{grade} ({status})</div></div>
    <div class="kpi"><div class="lbl">Days to Cutoff</div><div class="val">{days_left}d</div></div>
    <div class="kpi"><div class="lbl">Findings</div><div class="val">{len(scan.get('findings') or [])}</div></div>
  </div>
  <table>
    <thead><tr><th>Risk</th><th>Vendor</th><th>Source</th><th>Detected URL / Snippet</th><th>Recommended Migration</th></tr></thead>
    <tbody>{table_body}</tbody>
  </table>
  <p class="foot">Read-only public storefront audit (technical migration tooling, not legal advice). Print to PDF via browser (Ctrl/Cmd + P).</p>
</body></html>
"""
    return doc.encode("utf-8")


def build_migration_pack_zip(scan: dict[str, Any], *, order_id: str) -> bytes:
    """Build deterministic downloadable Migration Pack ZIP with SHA-256 manifest."""
    domain = str(scan.get("domain") or "your-store.myshopify.com")
    vendor_keys = sorted({str(f.get("vendorKey") or "") for f in (scan.get("findings") or []) if f.get("vendorKey")})
    pixel_ids = dict(scan.get("detectedPixelIds") or {})
    full_js = generate_web_pixel_js(
        domain=domain,
        vendor_keys=vendor_keys,
        pixel_ids=pixel_ids,
        preview_only=False,
    ).encode("utf-8")
    csv_bytes = _build_csv_inventory(scan)
    md_bytes = _build_checklist_md(scan, order_id)
    html_bytes = _build_report_html(scan, order_id)
    readme_bytes = (
        f"Liebreich Software — Shopify ScriptTag Rescue Migration Pack ({domain})\n"
        f"Order ID: {order_id}\n"
        f"Global Cutoff: 2027-03-01 ({scan.get('daysRemaining')} days remaining)\n\n"
        "Files included:\n"
        "  1. 01_customer_events_web_pixel.js   (Consent-gated Shopify Customer Events JS)\n"
        "  2. 02_scripttag_inventory.csv        (CWE-1236-safe ScriptTag & pixel inventory)\n"
        "  3. 03_migration_checklist_de_en.md   (Step-by-step DE/EN paste & QA guide)\n"
        "  4. 04_migration_report_a4.html       (Printable A4 Merchant/Agency sign-off report)\n"
        "  5. 05_agency_handoff.json            (Machine-readable audit + SHA-256 hashes)\n"
    ).encode("utf-8")

    files: dict[str, bytes] = {
        "README_START_HERE.txt": readme_bytes,
        "01_customer_events_web_pixel.js": full_js,
        "02_scripttag_inventory.csv": csv_bytes,
        "03_migration_checklist_de_en.md": md_bytes,
        "04_migration_report_a4.html": html_bytes,
    }
    manifest = {
        "schema": "liebreich-shopify-scripttag-rescue-v1",
        "orderId": order_id,
        "domain": domain,
        "cutoffDate": CUTOFF_DATE.isoformat(),
        "survivalScore": scan.get("survivalScore"),
        "grade": scan.get("grade"),
        "status": scan.get("status"),
        "counts": scan.get("counts"),
        "detectedPixelIds": pixel_ids,
        "sha256": {name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())},
    }
    files["05_agency_handoff.json"] = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return zbuf.getvalue()


async def scan_live_storefront(
    raw_url: str,
    *,
    timeout: float = DEFAULT_FETCH_TIMEOUT_S,
    verify_dns: bool = True,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Fetch and audit a public Shopify storefront safely with full SSRF isolation."""
    canonical = normalize_shopify_store_url(raw_url)
    owns_client = client is None
    if client is None:
        client = httpx.AsyncClient(trust_env=False, follow_redirects=False)
    try:
        resp, final_url, _chain, body, truncated = await fetch_public_page(
            client,
            canonical,
            timeout=timeout,
            max_bytes=MAX_STOREFRONT_BYTES,
            verify_dns=verify_dns,
        )
        text = body.decode("utf-8", errors="replace")
        result = analyze_storefront_html(text, final_url)
        result["httpStatus"] = int(resp.status_code)
        result["truncated"] = bool(truncated)
        result["isDemo"] = False
        return result
    finally:
        if owns_client:
            await client.aclose()


__all__ = [
    "CUTOFF_DATE",
    "InvalidDomainError",
    "SSRFBlockedError",
    "analyze_storefront_html",
    "build_demo_scan_result",
    "build_migration_pack_zip",
    "csv_cell",
    "days_until_cutoff",
    "generate_web_pixel_js",
    "normalize_shopify_store_url",
    "scan_live_storefront",
]
