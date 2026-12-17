import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import io
import zipfile

import pytest

from analyzers import attachment_analyzer
from analyzers.attachment_analyzer import (
    HIGH_RISK_EXTENSIONS,
    MAX_ARCHIVE_MEMBERS,
    analyze_attachments,
    html_documents,
)
from analyzers.body_analyzer import analyze_body


def _zip(names, password_flag=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name in names:
            z.writestr(name, b"x")
    data = buf.getvalue()
    if password_flag:
        # set the "encrypted" bit in every local and central header
        data = data.replace(b"PK\x03\x04\x14\x00\x00\x00", b"PK\x03\x04\x14\x00\x01\x00")
        data = data.replace(b"PK\x01\x02\x14\x03\x14\x00\x00\x00", b"PK\x01\x02\x14\x03\x14\x00\x01\x00")
    return data


def _analyze(filename, payload):
    return analyze_attachments([{"filename": filename, "content_type": "x", "payload": payload}])


def _types(result):
    return [a["type"] for a in result["attachments"][0]["anomalies"]]


@pytest.mark.parametrize("ext", [".iso", ".img", ".vhd", ".lnk", ".one"])
def test_new_high_risk_extensions(ext):
    assert ext in HIGH_RISK_EXTENSIONS
    assert "HIGH_RISK_EXTENSION" in _types(_analyze(f"invoice{ext}", b"data"))


def test_zip_members_are_checked():
    result = _analyze("docs.zip", _zip(["readme.txt", "invoice.pdf.exe", "setup.iso", "photo.png"]))
    assert _types(result).count("ARCHIVE_HIGH_RISK_MEMBER") >= 1
    archive = result["attachments"][0]["archive"]
    assert archive["member_count"] == 4
    assert "invoice.pdf.exe" in archive["flagged"] and "setup.iso" in archive["flagged"]
    assert "readme.txt" not in archive["flagged"]


def test_double_extension_member_without_risky_final_extension():
    result = _analyze("docs.zip", _zip(["invoice.pdf.docx"]))
    assert "ARCHIVE_DOUBLE_EXTENSION" in _types(result)


def test_clean_zip_has_no_archive_anomalies():
    result = _analyze("photos.zip", _zip(["a.png", "b.jpg", "notes.txt"]))
    assert [t for t in _types(result) if "ARCHIVE" in t] == []


def test_zip_detected_by_content_not_only_by_name():
    result = _analyze("report.dat", _zip(["run.exe"]))
    assert result["attachments"][0]["archive"] is not None
    assert "ARCHIVE_HIGH_RISK_MEMBER" in _types(result)


def test_broken_zip_does_not_crash():
    result = _analyze("x.zip", b"PK\x03\x04" + b"\x00" * 30)
    assert result["attachments"][0]["archive"]["error"]


def test_member_listing_is_bounded():
    names = [f"f{i}.txt" for i in range(MAX_ARCHIVE_MEMBERS + 50)]
    archive = _analyze("many.zip", _zip(names))["attachments"][0]["archive"]
    assert archive["truncated"] and len(archive["members"]) == MAX_ARCHIVE_MEMBERS


def test_encrypted_archive_flagged():
    result = _analyze("secret.zip", _zip(["a.txt"], password_flag=True))
    assert "ENCRYPTED_ARCHIVE" in _types(result)


@pytest.mark.parametrize("ext", [".pptm", ".xlsb", ".dotm", ".xltm"])
def test_macro_scan_runs_on_more_office_formats(monkeypatch, ext):
    calls = []
    monkeypatch.setattr(attachment_analyzer, "_check_office_macros",
                        lambda payload, name: calls.append(name) or {"has_macros": True, "macro_count": 1})
    result = _analyze(f"file{ext}", b"data")
    assert calls and "OFFICE_MACROS" in _types(result)


def test_html_attachment_urls_are_analyzed():
    html = b'<html><body><form action="https://paypal-pagamenti.com/login"><a href="https://amazon-rimborsi.com/x">go</a></form></body></html>'
    attachments = [{"filename": "invoice.html", "content_type": "text/html", "payload": html}]
    docs = html_documents(attachments)
    assert len(docs) == 1
    result = analyze_body({"text": "see attachment", "html": "", "subject": ""},
                          resolve=False, extra_html=docs)
    urls = [u["original"] for u in result["urls"]]
    assert "https://paypal-pagamenti.com/login" in urls and "https://amazon-rimborsi.com/x" in urls
    assert "URL_BRAND_IN_DOMAIN" in [a["type"] for a in result["anomalies"]]


def test_html_documents_ignores_other_attachments_and_decodes_utf16():
    assert html_documents([{"filename": "a.pdf", "payload": b"<a href='http://x.example'>"}]) == []
    doc = "<a href='https://e.example/ü'>".encode("utf-16")
    assert "https://e.example/ü" in html_documents([{"filename": "a.HTM", "payload": doc}])[0]
