import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import json
from pathlib import Path

import pytest
import requests

from analyzers.attachment_analyzer import analyze_attachments
from analyzers.body_analyzer import analyze_body
from analyzers.header_analyzer import _extract_ip, analyze_headers
from enrichment import lookup
from output.json_report import build_json
from output.report_html import generate_html_report
from parser.eml_parser import parse_eml
from scoring.scorer import compute_score

CORPUS = Path(__file__).parent / "corpus"
KEYS = ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "URLHAUS_API_KEY")


class FakeResponse:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload or {}

    def json(self):
        return self._payload


@pytest.fixture
def no_keys(monkeypatch):
    for k in KEYS:
        monkeypatch.delenv(k, raising=False)


@pytest.fixture
def all_keys(monkeypatch):
    for k in KEYS:
        monkeypatch.setenv(k, "test-key")


def _no_network(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("request made")
    monkeypatch.setattr(requests, "get", boom)
    monkeypatch.setattr(requests, "post", boom)


# --- #3 keys and "not checked" ---

def test_no_keys_means_no_requests_and_not_checked(monkeypatch, no_keys):
    _no_network(monkeypatch)
    assert lookup.lookup_ip_urlhaus("8.8.8.8")["status"] == "not_checked"
    assert lookup.lookup_ip("8.8.8.8")["status"] == "not_checked"
    assert lookup.lookup_hash("a" * 64)["status"] == "not_checked"
    assert lookup.lookup_url("https://example.com")["status"] == "not_checked"


def test_urlhaus_sends_auth_key(monkeypatch, all_keys):
    seen = {}

    def fake_post(url, headers=None, data=None, timeout=None):
        seen["headers"] = headers
        return FakeResponse(200, {"query_status": "no_results"})

    monkeypatch.setattr(requests, "post", fake_post)
    result = lookup.lookup_ip_urlhaus("8.8.8.8")
    assert seen["headers"] == {"Auth-Key": "test-key"}
    assert result["status"] == "not_found"


def test_urlhaus_rejected_key_is_an_error_not_clean(monkeypatch, all_keys):
    monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResponse(401))
    result = lookup.lookup_ip_urlhaus("8.8.8.8")
    assert result["status"] == "error" and not result["found"]


def test_enrichment_warns_about_missing_keys(monkeypatch, no_keys):
    _no_network(monkeypatch)
    enrichment = lookup.enrich_email({"received_chain": [{"ip": "8.8.8.8"}]}, {"urls": []},
                                     {"attachments": []})
    assert any("VIRUSTOTAL_API_KEY" in w for w in enrichment["warnings"])
    assert enrichment["ip_lookup"]["urlhaus"]["status"] == "not_checked"
    assert enrichment["anomalies"] == []


def test_html_report_does_not_say_clean_when_not_checked(monkeypatch, no_keys):
    _no_network(monkeypatch)
    parsed = parse_eml(str(CORPUS / "phishing" / "test_phishing.eml"))
    h = analyze_headers(parsed["headers"])
    b = analyze_body(parsed["body"], resolve=False)
    a = analyze_attachments(parsed["attachments"])
    e = lookup.enrich_email(h, b, a)
    html = generate_html_report("x.eml", parsed["headers"], h, b, a, e, compute_score(h, b, a, e))
    assert e["ip_lookup"] is not None
    assert "Clean" not in html.split("URLhaus", 1)[1].split("</div>", 1)[0]
    assert "not checked" in html


# --- #2 VirusTotal submission is opt-in ---

def test_vt_unknown_url_not_submitted_by_default(monkeypatch, all_keys):
    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse(404))
    posts = []
    monkeypatch.setattr(requests, "post", lambda *a, **k: posts.append(a) or FakeResponse(200))
    assert lookup.lookup_url("https://example.com/x")["status"] == "not_found"
    assert posts == []


def test_vt_submission_when_enabled(monkeypatch, all_keys):
    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse(404))
    posts = []
    monkeypatch.setattr(requests, "post", lambda *a, **k: posts.append(a) or FakeResponse(200))
    result = lookup.lookup_url("https://example.com/x", submit=True)
    assert result["status"] == "submitted_for_analysis" and len(posts) == 1


def test_vt_rate_limit_is_reported_and_stops_further_lookups(monkeypatch, all_keys):
    calls = []

    def fake_get(url, **k):
        calls.append(url)
        return FakeResponse(429)

    monkeypatch.setattr(requests, "get", fake_get)
    body = {"urls": [{"original": f"https://example.com/{i}", "final": f"https://example.com/{i}"}
                     for i in range(3)]}
    e = lookup.enrich_email({"received_chain": []}, body, {"attachments": []})
    assert len(calls) == 1
    assert [r["virustotal"]["status"] for r in e["url_lookups"]] == \
        ["rate_limited", "not_checked", "not_checked"]
    assert any("rate limit" in w for w in e["warnings"])


# --- #7 JSON ---

def test_json_contains_urls_iocs_and_version(monkeypatch, no_keys):
    parsed = parse_eml(str(CORPUS / "phishing" / "test_userinfo.eml"))
    h = analyze_headers(parsed["headers"])
    b = analyze_body(parsed["body"], resolve=False)
    a = analyze_attachments(parsed["attachments"])
    e = {"ip_lookup": None, "attachment_hashes": [], "url_lookups": [], "anomalies": [], "warnings": []}
    out = build_json("t.eml", "9.9", parsed["headers"], h, b, a, e, compute_score(h, b, a, e))
    json.dumps(out)  # serializable
    assert out["tool"] == {"name": "dolos", "version": "9.9"}
    assert out["body"]["urls"][0]["original"].startswith("https://www.paypal.com@")
    assert out["body"]["urls"][0]["has_userinfo"] is True
    assert "secure-check.example.net" in out["iocs"]["domains"]
    assert out["body"]["keywords"]
    assert out["header"]["received_chain"]


def test_json_lists_attachment_hashes():
    parsed = parse_eml(str(CORPUS / "phishing" / "test_pdf.eml"))
    h = analyze_headers(parsed["headers"])
    b = analyze_body(parsed["body"], resolve=False)
    a = analyze_attachments(parsed["attachments"])
    e = {"ip_lookup": None, "attachment_hashes": [], "url_lookups": [], "anomalies": [], "warnings": []}
    out = build_json("t.eml", "9.9", parsed["headers"], h, b, a, e, compute_score(h, b, a, e))
    assert out["iocs"]["files"] and len(out["iocs"]["files"][0]["sha256"]) == 64


# --- #9 IPv6 ---

def test_ipv6_in_received_hop():
    assert _extract_ip("from x ([IPv6:2001:db8::25]) by y") == "2001:db8::25"
    assert _extract_ip("from x ([203.0.113.7]) by y") == "203.0.113.7"
    assert _extract_ip("from x ([999.1.1.1]) by y") == ""


def test_private_ipv6_is_skipped():
    assert lookup._is_private_ip("fe80::1") and lookup._is_private_ip("::1")
    assert lookup._is_private_ip("10.1.2.3") and not lookup._is_private_ip("8.8.8.8")
    assert not lookup._is_private_ip("2606:4700::1111")
