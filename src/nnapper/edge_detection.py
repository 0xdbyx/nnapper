"""Offline, evidence-labelled hints for FQDNs resolving to shared edge networks.

This never probes a destination, contacts a third-party API, or asserts a WAF is
active. Range data is a bundled snapshot and can become outdated. No provider
match must never be interpreted as evidence that an IP is an origin.
"""
from __future__ import annotations

from ipaddress import ip_address, ip_network

# Cloudflare's published edge ranges (www.cloudflare.com/ips/, checked Nov 2026).
# Only this provider has bundled ranges; aliases provide limited hints for
# others. No automatic network refresh or additional DNS requests are made.
_CLOUDFLARE_NETWORKS = tuple(ip_network(value) for value in (
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18",
    "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15",
    "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
    "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
    "2c0f:f248::/32",
))

# Passive canonical-name hints. These do not imply the provider's WAF is enabled.
_CANONICAL_SUFFIXES = (
    ("incapdns.net", "Imperva", "CDN / possible WAF"),
    ("incapsula.com", "Imperva", "CDN / possible WAF"),
    ("impervadns.net", "Imperva", "CDN / possible WAF"),
    ("akamaiedge.net", "Akamai", "CDN / edge proxy"),
    ("edgekey.net", "Akamai", "CDN / edge proxy"),
    ("cloudfront.net", "Amazon CloudFront", "CDN / edge proxy"),
    ("fastly.net", "Fastly", "CDN / edge proxy"),
    ("fastlylb.net", "Fastly", "CDN / edge proxy"),
)


def describe_edge(address: str, canonical_name: str | None = None) -> dict | None:
    """Return a non-blocking provider hint, or None if there is no evidence."""
    parsed = ip_address(address)
    alias = (canonical_name or "").strip().rstrip(".").lower()
    provider = None
    basis = None
    edge_type = "CDN / possible WAF"
    # Address ownership takes precedence over a canonical-name hint if both
    # happen to exist: the DNS alias may describe a different delivery layer.
    if any(parsed in subnet for subnet in _CLOUDFLARE_NETWORKS):
        provider = "Cloudflare"
        basis = "Address matches a published Cloudflare IP range (bundled snapshot)"
    else:
        for suffix, candidate, kind in _CANONICAL_SUFFIXES:
            if alias == suffix or alias.endswith("." + suffix):
                provider, edge_type = candidate, kind
                basis = f"System-resolver canonical name: {alias}"
                break
    if provider is None:
        return None
    return {
        "ip": str(parsed),
        "provider": provider,
        "classification": edge_type,
        "evidence": basis,
        "warning": ("Possible CDN/reverse-proxy edge. Port and service results may reflect "
                    "shared provider infrastructure rather than the origin server. "
                    "HTTP/NSE responses may be challenged or modified; do not assume "
                    "origin exposure or confirmed WAF protection from this hint."),
        "waf_confirmed": False,
    }
