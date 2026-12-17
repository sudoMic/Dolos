import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests

from analyzers import body_analyzer
from analyzers.body_analyzer import analyze_body, is_resource_url


class _Response:
    def __init__(self, url, history=()):
        self.url = url
        self.history = list(history)
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.closed = True


def _body(text="", html=""):
    return {"text": text, "html": html, "subject": ""}


def test_no_resolve_makes_no_request(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network used with resolve=False")
    monkeypatch.setattr(requests, "get", boom)
    result = analyze_body(_body("see https://example.com/a"), resolve=False)
    assert result["urls"][0]["resolved"] is False
    assert result["anomalies"] == []


def test_resource_urls_are_not_requested(monkeypatch):
    calls = []
    monkeypatch.setattr(requests, "get", lambda url, **k: calls.append(url) or _Response(url))
    html = '<img src="https://cdn.example.com/logo.png?v=2"><a href="https://example.com/x">x</a>'
    analyze_body(_body(html=html))
    assert calls == ["https://example.com/x"]
    assert is_resource_url("https://cdn.example.com/a.PNG?x=1")
    assert not is_resource_url("https://example.com/png")


def test_response_is_closed(monkeypatch):
    seen = []

    def fake_get(url, **k):
        r = _Response(url)
        seen.append(r)
        return r

    monkeypatch.setattr(requests, "get", fake_get)
    analyze_body(_body("https://example.com/a"))
    assert seen and all(r.closed for r in seen)


def test_ssl_error_is_not_unreachable(monkeypatch):
    def fake_get(url, **k):
        raise requests.exceptions.SSLError("bad cert")
    monkeypatch.setattr(requests, "get", fake_get)
    result = analyze_body(_body("https://example.com/a"))
    assert result["urls"][0]["error"] == "ssl_error"
    types = [a["type"] for a in result["anomalies"]]
    assert "URL_SSL_ERROR" in types and "UNREACHABLE_URL" not in types


def test_connection_error_is_unreachable(monkeypatch):
    def fake_get(url, **k):
        raise requests.exceptions.ConnectionError("down")
    monkeypatch.setattr(requests, "get", fake_get)
    result = analyze_body(_body("https://example.com/a"))
    assert [a["type"] for a in result["anomalies"]] == ["UNREACHABLE_URL"]


def test_url_order_is_stable_and_punctuation_stripped():
    text = "first https://one.example/a. then (https://two.example/b) and https://three.example/c, end"
    urls = [u["original"] for u in analyze_body(_body(text), resolve=False)["urls"]]
    assert urls == ["https://one.example/a", "https://two.example/b", "https://three.example/c"]


def test_parentheses_inside_url_are_kept():
    text = "https://en.example.org/wiki/Foo_(bar)"
    assert analyze_body(_body(text), resolve=False)["urls"][0]["original"] == text
