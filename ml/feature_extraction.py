"""URL feature extraction.

IMPORTANT: this module only looks at the URL *text*. It never opens the URL,
resolves its DNS name or downloads anything. The same function is used for
training and for prediction, so the model always sees consistent inputs.
"""
import ipaddress
import math
import re
from collections import Counter
from urllib.parse import parse_qsl, urlsplit

# Hand-picked lists used as simple heuristics (they are inputs to the model,
# not final verdicts).
SHORTENING_SERVICES = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "bl.ink", "rb.gy",
    "t.ly", "lnkd.in", "s.id", "v.gd", "clck.ru", "shorte.st",
})

SUSPICIOUS_KEYWORDS = (
    "login", "signin", "verify", "secure", "account", "update", "banking",
    "confirm", "password", "wallet", "suspend", "billing", "invoice",
    "unlock", "validate", "authenticate", "webscr",
)

# Top-level domains that are frequently seen in abuse reports (heuristic list).
SUSPICIOUS_TLDS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work", "support",
    "rest", "icu", "buzz", "cyou", "monster", "zip", "mov", "country", "kim",
    "loan", "men", "download", "stream",
})

# Well-known brands and their official domains (first entry is shown to the user).
# A domain that imitates one of these names but is not official is a classic phishing trick.
BRANDS = {
    "flipkart": ("flipkart.com",),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazonaws.com"),
    "paypal": ("paypal.com", "paypal.me"),
    "google": ("google.com", "google.co.in", "googleapis.com", "googleusercontent.com", "googlemail.com"),
    "microsoft": ("microsoft.com", "microsoftonline.com"),
    "apple": ("apple.com", "icloud.com"),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com", "whatsapp.net"),
    "netflix": ("netflix.com",),
    "linkedin": ("linkedin.com",),
    "github": ("github.com", "github.io", "githubusercontent.com"),
    "twitter": ("twitter.com",),
    "yahoo": ("yahoo.com",),
    "dropbox": ("dropbox.com",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "myntra": ("myntra.com",),
    "swiggy": ("swiggy.com",),
    "zomato": ("zomato.com",),
    "irctc": ("irctc.co.in",),
    "hdfcbank": ("hdfcbank.com",),
    "icicibank": ("icicibank.com",),
    "airtel": ("airtel.in",),
}
# Brands that really do own many country domains (google.de, amazon.fr ...).
# For these, the exact brand name with a country ending is not flagged.
_MULTI_COUNTRY_BRANDS = frozenset({"google", "amazon", "microsoft", "apple", "facebook", "yahoo", "netflix", "paypal", "linkedin"})
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})

_COMMON_SECOND_LEVEL = frozenset({"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go"})
_NORMAL_CHARS = frozenset("./:-_?=&")

# The order of this list is the order of the model's input columns.
FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "num_dots",
    "num_subdomains",
    "is_https",
    "has_ip_address",
    "num_hyphens_host",
    "num_underscores",
    "num_at_symbols",
    "num_digits",
    "digit_ratio",
    "num_special_chars",
    "num_percent_encoded",
    "path_length",
    "num_path_segments",
    "query_length",
    "num_query_params",
    "has_url_shortener",
    "suspicious_keyword_count",
    "has_suspicious_tld",
    "has_punycode",
    "has_non_default_port",
    "has_double_slash_in_path",
    "has_embedded_url",
    "url_entropy",
    "tld_length",
    "longest_host_label",
    "is_brand_lookalike",
]


def _prepare(url):
    """Return (clean_text, parsed_parts, lowercase_host). Raise ValueError if unusable."""
    if not isinstance(url, str):
        raise ValueError("URL must be text")
    text = url.strip()
    if not text:
        raise ValueError("URL is empty")
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise ValueError(f"URL could not be parsed: {exc}") from exc
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError("URL has no hostname")
    return text, parts, host


def _is_ip_host(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # decimal (e.g. 3232235777) or hexadecimal (e.g. 0xC0A80101) disguised IPs
    return bool(re.fullmatch(r"0x[0-9a-f]+|\d{8,10}", host))


def _count_subdomains(host):
    labels = [label for label in host.split(".") if label]
    if labels and labels[0] == "www":
        labels = labels[1:]
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _COMMON_SECOND_LEVEL:
        base = 3  # e.g. example.co.uk
    else:
        base = 2  # e.g. example.com
    return max(len(labels) - base, 0)


def _entropy(text):
    if not text:
        return 0.0
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in Counter(text).values())


def _keywords_in(text):
    lowered = text.lower()
    return [word for word in SUSPICIOUS_KEYWORDS if word in lowered]


def _split_registered(host):
    """Return (registered_domain, subdomain_labels) using the same rule as _count_subdomains."""
    labels = [label for label in host.split(".") if label]
    size = 3 if (len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _COMMON_SECOND_LEVEL) else 2
    return ".".join(labels[-size:]), labels[:-size]


def _edit_distance(a, b):
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def _matches_brand(token, brand):
    cleaned = token.translate(_LEET).replace("rn", "m").replace("vv", "w")
    if cleaned == brand:
        return True
    return len(brand) >= 6 and len(cleaned) >= 5 and _edit_distance(cleaned, brand) == 1


def _lookalike_brand(host):
    """Return the official domain of the brand this host imitates, or None."""
    if _is_ip_host(host):
        return None
    registered, subdomains = _split_registered(host)
    reg_label = registered.split(".")[0]
    reg_tld = registered.split(".")[-1]
    for brand, official in BRANDS.items():
        if registered in official:
            continue
        tokens = [t for part in [reg_label] + subdomains for t in re.split(r"[-_]", part) if t]
        for token in tokens:
            if not _matches_brand(token, brand):
                continue
            exact_label = token == reg_label == brand
            if exact_label and brand in _MULTI_COUNTRY_BRANDS and len(reg_tld) == 2:
                continue
            return official[0]
    return None


def find_brand_lookalike(url):
    """Return the official domain this URL appears to imitate, or None."""
    return _lookalike_brand(_prepare(url)[2])


def get_hostname(url):
    """Lowercase hostname without a leading 'www.' (used to group URLs by site)."""
    host = _prepare(url)[2]
    return host[4:] if host.startswith("www.") else host


def find_suspicious_keywords(url):
    """Return the suspicious keywords found in the host, path and query."""
    _, parts, host = _prepare(url)
    return _keywords_in(host + parts.path + parts.query)


def extract_features(url):
    """Convert a URL string into a dict of numeric features (see FEATURE_NAMES).

    Raises ValueError if the text cannot be treated as a URL.
    """
    text, parts, host = _prepare(url)
    is_ip = _is_ip_host(host)
    path = parts.path or ""
    query = parts.query or ""

    try:
        port = parts.port
        has_port = int(port is not None and port not in (80, 443))
    except ValueError:
        has_port = 1  # an invalid port is itself unusual

    labels = [label for label in host.split(".") if label]
    tld = "" if is_ip or len(labels) < 2 else labels[-1]
    digits = sum(ch.isdigit() for ch in text)
    rest = (path + "?" + query).lower()

    features = {
        "url_length": len(text),
        "hostname_length": len(host),
        "num_dots": text.count("."),
        "num_subdomains": 0 if is_ip else _count_subdomains(host),
        "is_https": int(parts.scheme.lower() == "https"),
        "has_ip_address": int(is_ip),
        "num_hyphens_host": host.count("-"),
        "num_underscores": text.count("_"),
        "num_at_symbols": text.count("@"),
        "num_digits": digits,
        "digit_ratio": digits / len(text),
        "num_special_chars": sum(1 for ch in text if not ch.isalnum() and ch not in _NORMAL_CHARS),
        "num_percent_encoded": text.count("%"),
        "path_length": len(path),
        "num_path_segments": len([seg for seg in path.split("/") if seg]),
        "query_length": len(query),
        "num_query_params": len(parse_qsl(query, keep_blank_values=True)),
        "has_url_shortener": int((host[4:] if host.startswith("www.") else host) in SHORTENING_SERVICES),
        "suspicious_keyword_count": len(_keywords_in(host + path + query)),
        "has_suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "has_punycode": int("xn--" in host),
        "has_non_default_port": has_port,
        "has_double_slash_in_path": int("//" in path),
        "has_embedded_url": int("http" in rest),
        "url_entropy": _entropy(text),
        "tld_length": len(tld),
        "longest_host_label": max((len(label) for label in labels), default=0),
        "is_brand_lookalike": int(_lookalike_brand(host) is not None),
    }
    return {name: features[name] for name in FEATURE_NAMES}
