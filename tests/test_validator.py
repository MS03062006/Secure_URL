import pytest

from services.url_validator import validate_url


def test_valid_https_url_is_kept():
    result = validate_url("https://example.com/path?x=1")
    assert result.is_valid
    assert result.normalized_url == "https://example.com/path?x=1"


def test_missing_scheme_assumes_http_and_adds_note():
    result = validate_url("example.com")
    assert result.is_valid
    assert result.normalized_url == "http://example.com"
    assert result.notes


def test_host_is_lowercased_and_fragment_removed():
    result = validate_url("HTTPS://EXAMPLE.com/Path#section")
    assert result.normalized_url == "https://example.com/Path"


def test_international_host_becomes_punycode():
    assert validate_url("http://bücher.de").normalized_url == "http://xn--bcher-kva.de"


def test_ip_address_and_port_are_accepted():
    assert validate_url("http://192.168.1.1:8080/login").is_valid


@pytest.mark.parametrize("bad", [
    "", "   ", "javascript:alert(1)", "ftp://example.com", "file:///etc/passwd",
    "http://", "http://localhost", "http://exa mple.com", "http://-bad.com", "http://x.123",
    "http://example.com:99999",
])
def test_invalid_urls_are_rejected(bad):
    result = validate_url(bad)
    assert not result.is_valid
    assert result.error


def test_too_long_url_is_rejected():
    assert not validate_url("http://example.com/" + "a" * 3000).is_valid


def test_non_text_input_is_rejected():
    assert not validate_url(None).is_valid
    assert not validate_url(123).is_valid


@pytest.mark.parametrize("defanged,expected", [
    ("hxxps://www.flipkart.cm", "https://www.flipkart.cm"),
    ("hxxp://example[.]com/login", "http://example.com/login"),
    ("hxxps[:]//evil[.]com/a", "https://evil.com/a"),
    ("HXXPS://x(.)com", "https://x.com"),
])
def test_defanged_links_are_converted_and_noted(defanged, expected):
    result = validate_url(defanged)
    assert result.is_valid
    assert result.normalized_url == expected
    assert any("defanged" in note for note in result.notes)
