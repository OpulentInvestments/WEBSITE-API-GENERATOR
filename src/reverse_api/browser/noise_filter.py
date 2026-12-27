"""Noise detection for HAR entries.

This module provides functions to identify and filter out noise from network captures,
including analytics, tracking requests, and static assets.
"""

from __future__ import annotations

from typing import Any

# Noise filter configuration: domains/hosts known for analytics, tracking, and telemetry
_NOISE_DOMAINS = {
    # Analytics and tracking services
    "www.google-analytics.com",
    "analytics.google.com",
    "stats.g.doubleclick.net",
    "connect.facebook.net",
    "trln.facebook.com",
    "platform.twitter.com",
    "static.ads-twitter.com",
    "www.linkedin.com",
    "api.linkedin.com",
    "static.hotjar.com",
    "script.hotjar.com",
    "cdn.mxpnl.com",
    "interstitial.mxpnl.com",
    "track.hubspot.com",
    "static.zdassets.com",
    "cdn.drift.com",
    "plausible.io",
    "matomo.com",
    "cloudfront.net/analytics",
    # Advertising networks
    "doubleclick.net",
    "googleadservices.com",
    "googlesyndication.com",
    "adservice.google.com",
    "adservice.microsoft.com",
    "2o7.net",
    # CDNs often serving static assets
    "ajax.googleapis.com",
    "code.jquery.com",
    "cdnjs.cloudflare.com",
    "unpkg.com",
    "esm.sh",
    "skypack.io",
    "cdn.jsdelivr.net",
    # Telemetry and performance monitoring
    "boomerang.cdn.wordpress.com",
    "bam.nr-data.net",
    "beacon.newrelic.com",
    "api.newrelic.com",
    "data.newrelic.com",
    "raygun.com",
    "api.raygun.com",
    "sentry.io",
    "browser.sentry-cdn.com",
    "logrocket.io",
    "api.logrocket.io",
    # Other common trackers
    "quantserve.com",
    "pixel.facebook.com",
    "ad-emea.doubleclick.net",
    "ad-us.doubleclick.net",
    "securepubads.g.doubleclick.net",
    "pagead2.googlesyndication.com",
    "googletagmanager.com",
    "www.googletagmanager.com",
    "facebook.com",
    "twitter.com",
    "pinterest.com",
    "api.pinterest.com",
    "linkedin.com",
    "hotjar.com",
    "mixpanel.com",
    "segment.com",
    "cdn.segment.com",
    "hubspot.com",
    "static.hs-scripts.com",
    "js.hs-scripts.com",
    "zendesk.com",
    "help.zendesk.com",
    "drift.com",
}

# User agent patterns that indicate bots/crawlers
_BOT_USER_AGENTS = {
    "bot",
    "crawler",
    "spider",
    "scraper",
    "wget",
    "curl",
    "python-requests",
    "httpclient",
    "java/",
    "okhttp",
    "okhttpurlconnection",
    "apache-httpclient",
}

# Common query parameters in tracking/trivia URLs
_TRACKING_PARAMS = {
    "_ga", "_gat", "_gid", "_gac",  # Google Analytics
    "fbclid", "_fbc",  # Facebook
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",  # UTM
    "msclkid",  # Microsoft Clarity
    "li_fat_id",  # LinkedIn
}

# Static asset MIME types
_STATIC_MEDIA_PREFIXES = (
    "image/",
    "font/",
    "video/",
    "audio/",
    "text/css",
    "application/wasm",
    "application/font",
    "application/javascript",
)

# Static file extensions
_STATIC_SUFFIXES = (
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif",
    ".webp", ".avif", ".svg", ".ico", ".woff", ".woff2", ".ttf",
    ".otf", ".eot", ".mp4", ".webm", ".mp3", ".wav", ".wasm",
    ".webmanifest",
)


def is_static_type(mime_type: str | None) -> bool:
    """Check if MIME type indicates a static asset."""
    if not mime_type:
        return False
    if any(mime_type.startswith(p) for p in _STATIC_MEDIA_PREFIXES):
        return True
    if "javascript" in mime_type or "ecmascript" in mime_type:
        return True
    return False


def is_static_extension(url: str) -> bool:
    """Check if URL ends with a static asset extension."""
    url_lower = url.lower()
    for suffix in _STATIC_SUFFIXES:
        if url_lower.endswith(suffix):
            # Exclude CSS/JS that might be API responses
            if suffix in (".json", ".graphql", ".gql"):
                return False
            return True
    return False


def is_tracking_domain(url: str) -> bool:
    """Check if URL is from a known tracking/analytics domain."""
    url_lower = url.lower()
    for domain in _NOISE_DOMAINS:
        if domain.lower() in url_lower:
            return True
    # Check for common tracking subdomains
    if ".googletagmanager.com" in url_lower:
        return True
    if ".google-analytics.com" in url_lower:
        return True
    if "doubleclick.net" in url_lower:
        return True
    return False


def has_tracking_params(url: str) -> bool:
    """Check if URL contains tracking/query parameters."""
    if "?" not in url:
        return False
    query = url.split("?", 1)[1].lower()
    for param in _TRACKING_PARAMS:
        if param.lower() in query:
            return True
    return False


def is_bot_request(headers: list[tuple[str, str]] | None) -> bool:
    """Check if request appears to be from a bot/crawler."""
    if not headers:
        return False
    for name, value in headers:
        if name.lower() == "user-agent":
            value_lower = value.lower()
            for bot_pattern in _BOT_USER_AGENTS:
                if bot_pattern in value_lower:
                    return True
    return False


def is_noise_from_entry(entry: dict[str, Any]) -> bool:
    """Determine if a HAR entry should be filtered out as noise.

    A HAR entry is considered noise if:
    - URL points to a tracking/analytics domain
    - URL has tracking query parameters
    - Response is a static asset (image, CSS, font, etc.)
    - Request appears to be from a bot/crawler

    Args:
        entry: A HAR log entry dict with 'request' and 'response' fields

    Returns:
        True if the entry should be filtered out as noise, False otherwise
    """
    request = entry.get("request", {}) if isinstance(entry, dict) else {}
    response = entry.get("response", {}) if isinstance(entry, dict) else {}

    if not isinstance(request, dict):
        return True  # Can't analyze, skip it

    url = str(request.get("url") or "")

    # Check URL for static assets and tracking
    if url:
        if is_static_extension(url):
            return True
        if is_tracking_domain(url):
            return True
        if has_tracking_params(url):
            return True

    # Check MIME type for static content
    mime_type = None
    if isinstance(response, dict):
        content = response.get("content", {})
        if isinstance(content, dict):
            mime_type = content.get("mimeType")

    if is_static_type(mime_type):
        return True

    # Check request headers for bot/crawler
    sent_headers = []
    if isinstance(request, dict):
        # Headers might be in different places in different HAR formats
        headers = request.get("headers", [])
        if isinstance(headers, list):
            sent_headers = headers

    if is_bot_request(sent_headers):
        return True

    return False


def filter_har_entries(entries: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Filter noise from HAR entries.

    Args:
        entries: List of HAR log entries

    Returns:
        Tuple of (filtered entries, count of removed entries)
    """
    filtered = []
    removed_count = 0

    for entry in entries:
        if is_noise_from_entry(entry):
            removed_count += 1
        else:
            filtered.append(entry)

    return filtered, removed_count