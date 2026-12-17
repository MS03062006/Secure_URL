import pytest

from ml.feature_extraction import FEATURE_NAMES, extract_features, find_brand_lookalike, find_suspicious_keywords


def test_returns_every_feature_in_order():
    features = extract_features("https://example.com")
    assert list(features) == FEATURE_NAMES
    assert len(FEATURE_NAMES) == len(set(FEATURE_NAMES))


def test_basic_counts():
    f = extract_features("https://www.example.com/a/b/c?x=1&y=2")
    assert f["is_https"] == 1
    assert f["num_path_segments"] == 3
    assert f["num_query_params"] == 2
    assert f["num_subdomains"] == 0  # www is ignored
    assert f["hostname_length"] == len("www.example.com")


def test_subdomains_are_counted():
    assert extract_features("http://a.b.example.com")["num_subdomains"] == 2
    assert extract_features("http://shop.example.co.uk")["num_subdomains"] == 1


def test_ip_address_host():
    f = extract_features("http://192.168.0.1/login")
    assert f["has_ip_address"] == 1
    assert f["num_subdomains"] == 0
    assert extract_features("http://example.com")["has_ip_address"] == 0


def test_shortener_keywords_and_tld():
    assert extract_features("http://bit.ly/abc")["has_url_shortener"] == 1
    f = extract_features("http://secure-login.example.xyz/verify")
    assert f["suspicious_keyword_count"] >= 3
    assert f["has_suspicious_tld"] == 1
    assert "login" in find_suspicious_keywords("http://secure-login.example.xyz/verify")


def test_special_symbols():
    f = extract_features("http://user@example.com/a%20b_c")
    assert f["num_at_symbols"] == 1
    assert f["num_percent_encoded"] == 1
    assert f["num_underscores"] == 1


def test_missing_scheme_is_handled_like_http():
    assert extract_features("example.com/x") == extract_features("http://example.com/x")


def test_same_input_gives_same_output():
    url = "https://example.com/some/path?token=abc"
    assert extract_features(url) == extract_features(url)


@pytest.mark.parametrize("bad", ["", "   ", None, 5, "http://"])
def test_unusable_input_raises_value_error(bad):
    with pytest.raises(ValueError):
        extract_features(bad)


@pytest.mark.parametrize("url", [
    "https://www.flipkart.cm", "http://paypa1.com", "https://paypal.com.verify-login.xyz",
    "https://amazom.com", "https://flipkart-sale.shop", "https://goggle.com",
])
def test_brand_lookalikes_are_flagged(url):
    assert find_brand_lookalike(url) is not None
    assert extract_features(url)["is_brand_lookalike"] == 1


@pytest.mark.parametrize("url", [
    "https://www.flipkart.com", "https://login.flipkart.com/x", "https://www.paypal.com",
    "https://www.apple.com", "https://pineapple.com", "https://apply.com", "https://www.amazon.in",
    "https://www.amazon.fr", "https://www.amazonaws.com", "https://www.google.de",
    "https://www.wikipedia.org", "http://192.168.1.1/paypal",
])
def test_genuine_or_unrelated_domains_are_not_flagged(url):
    assert find_brand_lookalike(url) is None
    assert extract_features(url)["is_brand_lookalike"] == 0
