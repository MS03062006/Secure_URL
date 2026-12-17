"""URL validation and normalization.

This module only checks and rewrites the URL *text*. It never connects to the
address it is given.
"""
import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_OTHER_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*:(?!\d)")
_BAD_CHARS_RE = re.compile(r"[\s\x00-\x1f\x7f]")


_DEFANG_REPLACEMENTS = (
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[@\]"), "@"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
)
_DEFANGED_SCHEME_RE = re.compile(r"^hxxp(s?)(?=://)", re.IGNORECASE)


def refang(text):
    """Undo "defanging" used when sharing dangerous links safely.

    hxxps://example[.]com  ->  https://example.com
    This only rewrites text. Nothing is opened.
    """
    fixed = text
    for pattern, replacement in _DEFANG_REPLACEMENTS:
        fixed = pattern.sub(replacement, fixed)
    fixed = _DEFANGED_SCHEME_RE.sub(lambda m: "http" + m.group(1), fixed)
    return fixed


@dataclass
class ValidationResult:
    is_valid: bool
    normalized_url: str = ""
    error: str = ""
    notes: list = field(default_factory=list)


def _fail(message):
    return ValidationResult(is_valid=False, error=message)


def validate_url(raw, max_length=2048):
    """Check a user-supplied URL and return a normalized version.

    Normalization: trims spaces, assumes http:// when no scheme is given,
    lowercases the scheme and host, converts international hostnames to
    punycode and removes the #fragment. Path and query are left untouched.
    """
    if not isinstance(raw, str):
        return _fail("The URL must be text.")

    text = raw.strip()
    if not text:
        return _fail("Enter a URL to analyze.")
    if len(text) > max_length:
        return _fail(f"The URL is too long (maximum {max_length} characters).")
    if _BAD_CHARS_RE.search(text):
        return _fail("The URL must not contain spaces or control characters.")

    notes = []
    refanged = refang(text)
    if refanged != text:
        text = refanged
        notes.append("This looked like a defanged link (hxxp or [.]), so it was converted to a normal URL for analysis. It was not opened.")

    if "://" not in text:
        if _OTHER_SCHEME_RE.match(text):
            return _fail("Only http:// and https:// URLs can be analyzed.")
        text = "http://" + text
        notes.append("No scheme was given, so http:// was assumed.")

    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return _fail("This does not look like a valid URL (check the host and port).")

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return _fail("Only http:// and https:// URLs can be analyzed.")

    host = (parts.hostname or "").lower()
    if not host:
        return _fail("The URL has no host name, for example example.com.")

    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass

    if not is_ip:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return _fail("The host name contains characters that are not allowed.")
        if len(host) > 253:
            return _fail("The host name is too long.")
        labels = host.split(".")
        if len(labels) < 2 or not all(_LABEL_RE.match(label) for label in labels):
            return _fail("The host name is not valid. It should look like example.com.")
        if labels[-1].isdigit() or len(labels[-1]) < 2:
            return _fail("The host name must end with a valid domain such as .com or .org.")

    host_text = f"[{host}]" if ":" in host else host
    userinfo, has_userinfo, _ = parts.netloc.rpartition("@")
    netloc = (userinfo + "@" if has_userinfo else "") + host_text
    if port is not None:
        netloc += f":{port}"

    normalized = f"{scheme}://{netloc}{parts.path}"
    if parts.query:
        normalized += "?" + parts.query
    if parts.fragment:
        notes.append("The #fragment part was ignored.")

    return ValidationResult(is_valid=True, normalized_url=normalized, notes=notes)
