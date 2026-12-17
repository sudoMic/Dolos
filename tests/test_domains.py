import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from analyzers.body_analyzer import _extract_domain, _has_userinfo, _is_shortener
from analyzers.brands import check_brand_in_domain, check_typosquatting
from analyzers.domains import parse_host
from analyzers.header_analyzer import analyze_headers


# --- host normalization (#4) ---

def test_registrable_domain_uses_public_suffix_list():
    assert parse_host("mail.example.co.uk").registrable == "example.co.uk"
    assert parse_host("a.b.example.com").registrable == "example.com"
    # private suffixes: user-controlled, so the tenant is the registrable part
    assert parse_host("evil.github.io").registrable == "evil.github.io"


def test_punycode_is_decoded():
    host = parse_host("xn--mazon-3ve.com")
    assert host.punycode
    assert host.name == "\u0430mazon.com"


@pytest.mark.parametrize("url,expected", [
    ("https://paypal.com:443@evil.example/login", "evil.example"),
    ("http://evil.example\\@paypal.com/", "evil.example"),
    ("https://EVIL.example:8080/x?y=1", "evil.example"),
    ("https://xn--pypal-4ve.com/", "p\u0430ypal.com"),
])
def test_url_hostname_not_netloc(url, expected):
    assert _extract_domain(url) == expected


def test_userinfo_flagged():
    assert _has_userinfo("https://paypal.com@evil.example/")
    assert not _has_userinfo("https://paypal.com/a@b")
    assert not _has_userinfo("https://example.com/")


def test_shortener_matches_www_and_subdomains():
    assert _is_shortener("bit.ly")
    assert _is_shortener("www.bit.ly")
    assert not _is_shortener("notbit.ly")


def test_subdomain_does_not_hide_typosquatting():
    assert check_typosquatting("login.paypa1.com")
    assert not check_typosquatting("mail.paypal.com")


def test_reply_to_on_subdomain_is_not_a_mismatch():
    headers = {
        "from": "Shop <news@example.org>",
        "reply_to": "support@mail.example.org",
        "return_path": "",
        "authentication_results": "",
        "received_spf": "",
        "received": [],
    }
    assert analyze_headers(headers)["sender"]["reply_to_mismatch"] is False
    headers["reply_to"] = "support@other.example"
    assert analyze_headers(headers)["sender"]["reply_to_mismatch"] is True


# --- brand words in domains (#1) ---

@pytest.mark.parametrize("domain", [
    "paypal-pagamenti.com",
    "amazon-rimborsi.com",
    "intesasanpaolo-sicurezza.it",
    "poste-it.com",
    "paypal.com.account-check.tk",
    "paypal.tk",
])
def test_brand_in_domain_detected(domain):
    assert check_brand_in_domain(domain), domain


@pytest.mark.parametrize("domain", [
    "paypal.com", "www.paypal.com", "mail.amazon.it", "amazon.co.jp",
    "accountprotection.microsoft.com", "github.com", "intesasanpaolo.it",
    "example.com", "gmail.com",
])
def test_brand_owned_domains_not_flagged(domain):
    assert not check_brand_in_domain(domain), domain
    assert not check_typosquatting(domain), domain


def test_sender_brand_in_domain_anomaly_scores():
    headers = {
        "from": "PayPal <info@paypal-pagamenti.com>",
        "reply_to": "", "return_path": "",
        "authentication_results": "spf=pass; dkim=pass; dmarc=pass",
        "received_spf": "", "received": [],
    }
    result = analyze_headers(headers)
    assert [a["type"] for a in result["anomalies"]] == ["BRAND_IN_DOMAIN"]


def test_no_double_count_with_typosquatting():
    headers = {
        "from": "x <info@paypal-login.com>", "reply_to": "", "return_path": "",
        "authentication_results": "spf=pass", "received_spf": "", "received": [],
    }
    types = [a["type"] for a in analyze_headers(headers)["anomalies"]]
    assert types == ["TYPOSQUATTING"]
