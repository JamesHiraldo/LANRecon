from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit


MAX_TRANSIENT_PAYLOAD = 768
MAX_EVIDENCE_LENGTH = 240

_SECRET_PATTERNS = (
    re.compile(r"(?i)(authorization\s*:\s*(?:basic|bearer)\s+)[^\s\r\n]+"),
    re.compile(r"(?i)((?:username|user|login|password|passwd|pass|pwd|token|secret|api[_-]?key|session(?:id)?)\s*[=:]\s*)[^&\s;\r\n]+"),
    re.compile(r"(?i)(cookie\s*:\s*)[^\r\n]+"),
    re.compile(r"(?i)^((?:USER|PASS|AUTH|LOGIN)\s+).+$", re.MULTILINE),
)


def bounded_payload(data: bytes | bytearray | memoryview | None) -> bytes:
    if not data:
        return b""
    return bytes(data[:MAX_TRANSIENT_PAYLOAD])


def redact_text(value: str, limit: int = MAX_EVIDENCE_LENGTH) -> str:
    """Return display-safe evidence with common secrets and URL queries removed."""
    text = value.replace("\x00", " ")
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(lambda match: f"{match.group(1)}<redacted>", text)
    text = text.replace("\r", " ").replace("\n", " ")
    text = re.sub(r"(?i)(https?://[^\s?]+)\?[^\s]+", r"\1?<redacted-query>", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def payload_text(payload: bytes) -> str:
    return payload.decode("utf-8", errors="replace")


def sanitized_payload_evidence(payload: bytes) -> str:
    return redact_text(payload_text(bounded_payload(payload)))


def redacted_indicator(label: str, protocol: str) -> str:
    return f"{protocol}: {label} observed; credential value not retained"


def safe_url_surface(value: str) -> str:
    try:
        parts = urlsplit(value)
        return f"{parts.scheme}://{parts.netloc}{parts.path[:96]}"
    except ValueError:
        return "malformed URL surface"


def masked_dns_name(name: str) -> str:
    clean = name.rstrip(".").lower()
    if not clean:
        return "unknown"
    labels = clean.split(".")
    if len(labels) <= 2:
        return clean[:96]
    digest = hashlib.sha256(labels[0].encode("utf-8", errors="ignore")).hexdigest()[:10]
    return f"label-{digest}." + ".".join(labels[-2:])[:80]


def evidence_is_sanitized(value: str) -> bool:
    lowered = value.lower()
    forbidden = ("authorization: basic ", "authorization: bearer ", "password=", "passwd=", "cookie:")
    return not any(marker in lowered and "<redacted>" not in lowered for marker in forbidden)
