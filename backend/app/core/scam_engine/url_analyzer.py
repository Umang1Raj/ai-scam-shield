"""
SSRF-safe deterministic URL heuristic analyzer.
Strictly parses URLs without ever making outbound network requests.
"""

import ipaddress
import re
from urllib.parse import urlparse

from app.core.scam_engine.schemas import HeuristicFinding

SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$")

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "loan", "work", "zip", "mov",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy",
}


class URLHeuristicAnalyzer:
    """Performs safe, offline URL and domain checks without fetching the URL."""

    def analyze(self, raw_url: str) -> list[HeuristicFinding]:
        findings: list[HeuristicFinding] = []
        candidate = raw_url.strip()
        if not candidate:
            return findings

        if "://" not in candidate:
            scheme_match = SCHEME_RE.match(candidate)
            # Only prepend http:// if there is no explicit scheme (or it looks like host:port)
            if not scheme_match or scheme_match.group(2).split("/", 1)[0].isdigit():
                candidate = f"http://{candidate}"

        try:
            parsed = urlparse(candidate)
            port = parsed.port
        except ValueError:
            findings.append(
                HeuristicFinding(
                    code="INVALID_URL",
                    severity="high",
                    description="URL could not be safely parsed.",
                )
            )
            return findings

        if port is not None and port < 1:
            findings.append(
                HeuristicFinding(
                    code="INVALID_URL",
                    severity="high",
                    description="URL contains an invalid port.",
                )
            )
            return findings

        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            severity = "low" if scheme in ("mailto", "tel") else "high"
            findings.append(
                HeuristicFinding(
                    code="UNSAFE_SCHEME",
                    severity=severity,
                    description=f"Disallowed or non-web URL scheme '{scheme}'.",
                )
            )

        if parsed.username or parsed.password:
            findings.append(
                HeuristicFinding(
                    code="USERINFO_IN_URL",
                    severity="high",
                    description="URL contains embedded credentials/userinfo (@), a common phishing obfuscation.",
                )
            )

        hostname = (parsed.hostname or "").lower().rstrip(".")
        if not hostname:
            findings.append(
                HeuristicFinding(
                    code="MISSING_HOST",
                    severity="medium",
                    description="URL is missing a valid hostname.",
                )
            )
            return findings

        # Check raw IP address & SSRF-sensitive ranges (including IPv4-mapped IPv6)
        try:
            ip = ipaddress.ip_address(hostname)
            mapped = getattr(ip, "ipv4_mapped", None)
            if mapped is not None:
                ip = mapped
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                findings.append(
                    HeuristicFinding(
                        code="SSRF_INTERNAL_IP",
                        severity="high",
                        description=f"URL targets a private, loopback, or reserved IP address ({hostname}).",
                    )
                )
            else:
                findings.append(
                    HeuristicFinding(
                        code="RAW_IP_HOST",
                        severity="medium",
                        description=f"URL uses a raw IP address ({hostname}) instead of a domain name.",
                    )
                )
        except ValueError:
            # Domain name checks
            if hostname in ("localhost", "localhost.localdomain"):
                findings.append(
                    HeuristicFinding(
                        code="SSRF_LOCALHOST",
                        severity="high",
                        description="URL targets localhost.",
                    )
                )

            if "xn--" in hostname:
                findings.append(
                    HeuristicFinding(
                        code="PUNYCODE_DOMAIN",
                        severity="high",
                        description="Domain uses punycode (xn--), which may indicate an IDN homograph attack.",
                    )
                )

            if hostname in URL_SHORTENERS:
                findings.append(
                    HeuristicFinding(
                        code="URL_SHORTENER",
                        severity="medium",
                        description=f"URL uses a link shortener ({hostname}) that hides the final destination.",
                    )
                )

            parts = hostname.split(".")
            if len(parts) >= 4:
                findings.append(
                    HeuristicFinding(
                        code="EXCESSIVE_SUBDOMAINS",
                        severity="medium",
                        description=f"Domain has {len(parts) - 2} subdomains, often used to mimic trusted brands.",
                    )
                )

            tld = parts[-1] if len(parts) > 1 else ""
            if tld in SUSPICIOUS_TLDS:
                findings.append(
                    HeuristicFinding(
                        code="SUSPICIOUS_TLD",
                        severity="medium",
                        description=f"Domain uses a high-risk top-level domain (.{tld}).",
                    )
                )

        return findings
