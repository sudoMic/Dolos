import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analyzers.body_analyzer import analyze_body
from parser.eml_parser import parse_eml


def _write(tmp_path, raw: bytes):
    path = tmp_path / "t.eml"
    path.write_bytes(raw)
    return str(path)


def test_rfc2047_subject_and_display_name(tmp_path):
    raw = (
        b"From: =?UTF-8?B?QW1hem9uIFPDqWN1cml0eQ==?= <a@example.com>\r\n"
        b"Subject: =?UTF-8?Q?Verifica_il_tuo_account_=C3=A8_urgente?=\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n"
    )
    parsed = parse_eml(_write(tmp_path, raw))
    assert parsed["headers"]["subject"] == "Verifica il tuo account è urgente"
    assert "Sécurity" in parsed["headers"]["from"]


def test_declared_charset_is_honored(tmp_path):
    body = "Il tuo conto è sospeso, verifica subito".encode("iso-8859-1")
    raw = (
        b"From: a@example.com\r\nSubject: x\r\n"
        b"Content-Type: text/plain; charset=iso-8859-1\r\n"
        b"Content-Transfer-Encoding: 8bit\r\n\r\n" + body + b"\r\n"
    )
    parsed = parse_eml(_write(tmp_path, raw))
    assert "è sospeso" in parsed["body"]["text"]


def test_unknown_charset_falls_back(tmp_path):
    raw = (
        b"From: a@example.com\r\nSubject: x\r\n"
        b"Content-Type: text/plain; charset=x-bogus\r\n\r\nplain text\r\n"
    )
    assert "plain text" in parse_eml(_write(tmp_path, raw))["body"]["text"]


def test_raw_utf8_in_headers_is_kept(tmp_path):
    raw = "From: a@аmazon.com\r\nSubject: x\r\n\r\nbody\r\n".encode()
    assert "аmazon.com" in parse_eml(_write(tmp_path, raw))["headers"]["from"]


def test_subject_counts_for_keywords(tmp_path):
    raw = (
        b"From: a@example.com\r\n"
        b"Subject: URGENT verify your account password immediately suspended\r\n"
        b"Content-Type: text/plain\r\n\r\nciao\r\n"
    )
    parsed = parse_eml(_write(tmp_path, raw))
    with_subject = analyze_body(parsed["body"])
    parsed["body"]["subject"] = ""
    without = analyze_body(parsed["body"])
    assert len(with_subject["anomalies"]) > len(without["anomalies"])


def test_attachment_detection_variants(tmp_path):
    raw = (
        b"From: a@example.com\r\nSubject: x\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=B\r\n\r\n"
        b"--B\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
        b"--B\r\nContent-Type: application/pdf; name=\"a.pdf\"\r\n\r\n%PDF-1.4\r\n"
        b"--B\r\nContent-Type: application/zip\r\nContent-Disposition: ATTACHMENT; filename=b.zip\r\n\r\nPK\r\n"
        b"--B--\r\n"
    )
    parsed = parse_eml(_write(tmp_path, raw))
    assert [a["filename"] for a in parsed["attachments"]] == ["a.pdf", "b.zip"]
    assert parsed["body"]["text"].strip() == "body"
