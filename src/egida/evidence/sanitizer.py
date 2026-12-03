import re

_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----", re.S),
    re.compile(r"(?i)(password|passphrase|passwd|secret|token|private[_ -]?key)\s*[:=]\s*\S+"),
    # crypt(3) password hashes such as $6$salt$hash or $y$j9T$salt$hash.
    re.compile(r"\$(?:1|2[abxy]?|5|6|y|gy|7)\$[^\s:]+"),
)


def sanitize(text: str) -> str:
    result = text
    for pattern in _SECRET_PATTERNS:
        result = pattern.sub("[REDACTED]", result)
    return result
