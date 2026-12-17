"""Plain-language explanations of URL characteristics.

These rules describe what was *observed* in the URL. The Random Forest weighs
all features together, so one flag alone does not decide the result.
"""
from ml.feature_extraction import find_brand_lookalike, find_suspicious_keywords

SUSPICIOUS = "suspicious"
NEUTRAL = "neutral"


def _item(signal, title, detail):
    return {"signal": signal, "title": title, "detail": detail}


def explain(url, features):
    """Return a list of {signal, title, detail} dicts for the given URL."""
    items = []

    if features["is_brand_lookalike"]:
        official = find_brand_lookalike(url)
        items.append(_item(SUSPICIOUS, "Imitates a well-known brand",
                           f"The domain resembles {official} but is not that site's official domain. "
                           "Impersonating a trusted name is a common phishing trick."))
    if features["has_ip_address"]:
        items.append(_item(SUSPICIOUS, "IP address instead of a domain name",
                           "Legitimate services normally use a registered domain name."))
    if features["is_https"]:
        items.append(_item(NEUTRAL, "Uses HTTPS",
                           "HTTPS encrypts the connection, but many phishing sites use it too, so it does not prove a site is genuine."))
    else:
        items.append(_item(SUSPICIOUS, "Does not use HTTPS",
                           "The connection is not encrypted. This is a weak signal on its own."))
    if features["url_length"] > 75:
        items.append(_item(SUSPICIOUS, "Long URL",
                           f"The URL has {int(features['url_length'])} characters. Long URLs can hide the real destination."))
    if features["num_subdomains"] >= 3:
        items.append(_item(SUSPICIOUS, "Many subdomains",
                           f"The host has {int(features['num_subdomains'])} subdomain levels, which can imitate a trusted name."))
    if features["num_at_symbols"]:
        items.append(_item(SUSPICIOUS, "Contains an @ symbol",
                           "Browsers ignore everything before the @, which can disguise the real host."))
    if features["has_url_shortener"]:
        items.append(_item(SUSPICIOUS, "URL shortening service",
                           "A shortened link hides its final destination."))
    if features["has_punycode"]:
        items.append(_item(SUSPICIOUS, "International characters in the domain",
                           "Look-alike characters can imitate well-known domain names."))
    keywords = find_suspicious_keywords(url)
    if keywords:
        items.append(_item(SUSPICIOUS, "Sensitive keywords",
                           "Found: " + ", ".join(keywords) + ". Phishing pages often use words like these to look official."))
    if features["has_suspicious_tld"]:
        items.append(_item(SUSPICIOUS, "Frequently abused domain ending",
                           "The domain ending is common in abuse reports. Many legitimate sites use it too."))
    if features["num_hyphens_host"] >= 3:
        items.append(_item(SUSPICIOUS, "Many hyphens in the domain",
                           f"The host contains {int(features['num_hyphens_host'])} hyphens."))
    if features["has_non_default_port"]:
        items.append(_item(SUSPICIOUS, "Unusual port number", "The URL uses a non-standard port."))
    if features["has_embedded_url"]:
        items.append(_item(SUSPICIOUS, "Another web address inside the URL",
                           "The path or query contains 'http', which is sometimes used for redirect tricks."))
    if features["has_double_slash_in_path"]:
        items.append(_item(SUSPICIOUS, "Double slash in the path",
                           "An extra // inside the path is unusual."))
    if features["digit_ratio"] > 0.25:
        items.append(_item(SUSPICIOUS, "High share of digits",
                           f"{features['digit_ratio'] * 100:.0f}% of the characters are digits."))
    if features["url_entropy"] > 4.8:
        items.append(_item(SUSPICIOUS, "Random-looking characters",
                           "The URL has high character entropy, which can indicate generated text."))
    if features["num_path_segments"] >= 5:
        items.append(_item(SUSPICIOUS, "Deep path",
                           f"The path has {int(features['num_path_segments'])} segments."))

    if not any(item["signal"] == SUSPICIOUS for item in items):
        items.append(_item(NEUTRAL, "No common warning patterns found",
                           "None of the simple warning patterns checked here were present. This does not guarantee the site is safe."))
    return items
