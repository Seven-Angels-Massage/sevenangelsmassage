"""Fail-closed validation of Globalping's pinned HTTPS certificate evidence."""
from datetime import datetime, timezone


def _timestamp(value):
    if not isinstance(value, str):
        raise ValueError("missing certificate timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("unqualified certificate timestamp")
    return parsed


def certificate_ok(tls, apex, *, now=None):
    """Trust-chain authorization alone does not establish the apex DNS-ID.

    Globalping exposes certificate SANs as a comma-separated string. This
    apex requires an exact DNS SAN; a wildcard for subdomains is insufficient.
    Never fall back to CN or treat absent evidence as a successful test.
    """
    if (not isinstance(tls, dict) or tls.get("authorized") is not True
            or tls.get("protocol") not in ("TLSv1.2", "TLSv1.3")
            or tls.get("error")):
        return False
    subject = tls.get("subject")
    alt = subject.get("alt") if isinstance(subject, dict) else None
    if (not isinstance(alt, str) or any(ch in alt for ch in ('"', "\\", "\n", "\r"))):
        return False  # Ambiguous/escaped SAN representation: refuse to infer DNS-ID.
    if not any(
            field.strip().lower() == "dns:" + apex.lower() for field in alt.split(",")):
        return False
    try:
        now = datetime.now(timezone.utc) if now is None else now
        return _timestamp(tls.get("createdAt")) <= now < _timestamp(tls.get("expiresAt"))
    except (ValueError, TypeError, OverflowError):
        return False
