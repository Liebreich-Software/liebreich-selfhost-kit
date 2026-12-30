"""SSRF-safe, DNS-rebinding-pinned HTTP page fetcher for HTML pages, CSS assets, and crawl targets.

Every request connects ONLY to IP addresses that already passed
`security.resolve_public_ips` (public unicast only). The `Host` header and TLS
`server_hostname`/SNI keep the original domain, so virtual hosting and
certificate verification are unaffected while DNS-rebinding between validation
and connect is impossible. EVERY redirect hop is re-validated.
"""

from __future__ import annotations

import asyncio

import httpx

from barrierpulse.security import (
    SSRFBlockedError,
    client_supports_ip_pinning,
    pinned_request_args,
    validate_public_url,
)

MAX_PAGE_BYTES = 1_572_864  # 1.5 MB hard cap per HTML page
MAX_REDIRECTS = 5
USER_AGENT = "BarrierPulse-LiebreichSoftware/1.0 (+https://liebreichsoftware.com)"


async def fetch_public_page(
    client: httpx.AsyncClient,
    start_url: str,
    *,
    timeout: float = 8.0,
    max_bytes: int = MAX_PAGE_BYTES,
    verify_dns: bool = True,
    pin_dns: bool | None = None,
    accept: str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
) -> tuple[httpx.Response, str, list[str], bytes, bool]:
    """Fetch `start_url` with SSRF validation, IP pinning, redirect re-validation
    and a hard streaming byte cap.

    Returns (response, final_url, redirect_chain, body_bytes, truncated).
    Raises SSRFBlockedError for blocked targets/redirects and httpx errors for
    network failures.
    """
    loop = asyncio.get_running_loop()
    total_budget = max(0.5, float(timeout))
    deadline = loop.time() + total_budget

    async def _resolve(url: str) -> tuple[str, list[str]]:
        rem = deadline - loop.time()
        if rem <= 0.05:
            raise httpx.ConnectTimeout("DNS/request budget exceeded")
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(validate_public_url, url, resolve_dns=verify_dns),
                timeout=min(rem, 4.0) if verify_dns else rem,
            )
        except TimeoutError as exc:
            raise httpx.ConnectTimeout("DNS resolution timed out") from exc

    current, ips = await _resolve(start_url)
    chain: list[str] = [current]
    base_headers = {
        "User-Agent": USER_AGENT,
        "Accept": accept,
        "Accept-Language": "de-DE,de;q=0.9,en;q=0.8,at;q=0.7,ch;q=0.7",
    }
    if pin_dns is None:
        pin_dns = client_supports_ip_pinning(client)
    pin_dns = bool(pin_dns and ips)

    for _ in range(MAX_REDIRECTS + 1):
        candidates: list[str | None] = list(ips[:3]) if pin_dns else [None]
        last_exc: Exception | None = None
        redirected = False

        for pinned_ip in candidates:
            rem = deadline - loop.time()
            if rem <= 0.1:
                raise httpx.ReadTimeout("Request wall-clock budget exceeded")
            req_timeout = httpx.Timeout(
                connect=min(rem, 4.0),
                read=rem,
                write=min(rem, 4.0),
                pool=min(rem, 2.0),
            )
            req_url, req_headers, req_extensions = pinned_request_args(
                current, pinned_ip, base_headers
            )
            try:
                async with client.stream(
                    "GET",
                    req_url,
                    headers=req_headers,
                    extensions=req_extensions,
                    timeout=req_timeout,
                    follow_redirects=False,
                ) as resp:
                    if resp.status_code in {301, 302, 303, 307, 308}:
                        loc = resp.headers.get("location")
                        if not loc:
                            rem_body = max(0.05, deadline - loop.time())
                            try:
                                body = await asyncio.wait_for(resp.aread(), timeout=rem_body)
                            except TimeoutError as exc:
                                raise httpx.ReadTimeout("Redirect body read exceeded wall-clock budget") from exc
                            return resp, current, chain, body[:max_bytes], len(body) > max_bytes
                        next_url = str(httpx.URL(current).join(loc))
                        # Critical SSRF guard on EVERY redirect hop!
                        next_url, ips = await _resolve(next_url)
                        chain.append(next_url)
                        current = next_url
                        redirected = True
                        break

                    chunks: list[bytes] = []
                    total = 0
                    truncated = False
                    # chunk_size=None yields each decoded network chunk immediately instead of
                    # buffering 16 KiB in httpx.ByteChunker (which would hide partial HTML on stalls).
                    chunk_iter = resp.aiter_bytes().__aiter__()
                    while True:
                        rem_chunk = deadline - loop.time()
                        if rem_chunk <= 0.0:
                            truncated = True
                            break
                        try:
                            chunk = await asyncio.wait_for(anext(chunk_iter), timeout=rem_chunk)
                        except StopAsyncIteration:
                            break
                        except (TimeoutError, httpx.ReadTimeout) as exc:
                            # Graceful partial-result recovery: if we already received usable
                            # HTML bytes before the origin stalled, return a truncated partial
                            # payload instead of crashing the audit into a timeout error.
                            if total >= 256:
                                truncated = True
                                break
                            raise httpx.ReadTimeout("Response stream exceeded wall-clock budget") from exc
                        remaining = max_bytes - total
                        if remaining <= 0:
                            truncated = True
                            break
                        if len(chunk) > remaining:
                            chunks.append(chunk[:remaining])
                            total += remaining
                            truncated = True
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                    return resp, current, chain, b"".join(chunks), truncated
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                # Try the next validated public IP before giving up.
                last_exc = exc
                continue

        if redirected:
            continue
        if last_exc is not None:
            raise last_exc
        raise RuntimeError("HTTP request failed without a response")

    raise RuntimeError(f"Exceeded {MAX_REDIRECTS} HTTP redirects")
