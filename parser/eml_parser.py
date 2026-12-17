import email
import email.policy
from email.header import decode_header, make_header
from pathlib import Path


def parse_eml(filepath: str) -> dict:
    """
    Parses a .eml file and returns a structured dictionary with headers, body and attachments.
    """
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {filepath}")
    if path.suffix.lower() != ".eml":
        raise ValueError(f"File must be a .eml: {filepath}")

    # Binary mode: the declared charset of each part decides how it is decoded
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=email.policy.compat32)

    headers = _extract_headers(msg)
    body = _extract_body(msg)
    body["subject"] = headers["subject"]

    return {
        "headers": headers,
        "body": body,
        "attachments": _extract_attachments(msg),
    }


def _raw_get(msg, name: str, default: str = "") -> str:
    """First header value with this name, untouched by Header objects (keeps 8-bit bytes)."""
    lname = name.lower()
    for key, value in msg.raw_items():
        if key.lower() == lname:
            return value
    return default


def _raw_get_all(msg, name: str) -> list:
    lname = name.lower()
    return [value for key, value in msg.raw_items() if key.lower() == lname]


def _raw_text(value) -> str:
    """
    Header value as str. Raw 8-bit bytes in a header reach us as surrogate escapes:
    restore them as UTF-8 (latin-1 as last resort) instead of losing them.
    """
    text = str(value)
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        raw = text.encode("utf-8", errors="surrogateescape")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("latin-1")


def decode_header_value(value) -> str:
    """
    Decode an RFC 2047 encoded header (=?UTF-8?B?...?=) to plain text.
    Falls back to the raw string when the encoding is broken.
    """
    if value is None:
        return ""
    text = _raw_text(value)
    try:
        return str(make_header(decode_header(text)))
    except Exception:
        return text


def _extract_headers(msg) -> dict:
    """
    Extracts all relevant headers from the message.
    """
    headers = {}

    # Main fields (display names and subject may be RFC 2047 encoded)
    headers["from"] = decode_header_value(_raw_get(msg, "From"))
    headers["to"] = decode_header_value(_raw_get(msg, "To"))
    headers["reply_to"] = decode_header_value(_raw_get(msg, "Reply-To"))
    headers["return_path"] = _raw_text(_raw_get(msg, "Return-Path"))
    headers["subject"] = decode_header_value(_raw_get(msg, "Subject"))
    headers["date"] = _raw_text(_raw_get(msg, "Date"))
    headers["message_id"] = _raw_text(_raw_get(msg, "Message-ID"))
    headers["x_mailer"] = decode_header_value(_raw_get(msg, "X-Mailer"))

    # Authentication results (SPF, DKIM, DMARC)
    headers["authentication_results"] = _raw_text(_raw_get(msg, "Authentication-Results"))
    headers["received_spf"] = _raw_text(_raw_get(msg, "Received-SPF"))
    headers["dkim_signature"] = _raw_text(_raw_get(msg, "DKIM-Signature"))

    # Received chain: each hop is a list element
    headers["received"] = [_raw_text(r) for r in _raw_get_all(msg, "Received")]

    return headers


def _is_attachment(part) -> bool:
    """
    A part is an attachment when its disposition says so (any case) or when it
    carries a file name, including a bare name= parameter in Content-Type.
    """
    if part.is_multipart():
        return False
    disposition = str(part.get("Content-Disposition", "")).lower()
    return "attachment" in disposition or part.get_filename() is not None


def _decode_text_part(part) -> str:
    """
    Decode a text part with its declared charset (UTF-8 when missing or unknown).
    """
    payload = part.get_payload(decode=True)
    if not payload:
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def _extract_body(msg) -> dict:
    """
    Extracts the message body as plain text and HTML.
    Transfer encodings (base64, quoted-printable, 7bit/8bit) and charsets are handled per part.
    """
    body = {
        "text": "",
        "html": "",
    }

    for part in msg.walk():
        if part.is_multipart() or _is_attachment(part):
            continue
        content_type = part.get_content_type()
        if content_type == "text/plain":
            text = _decode_text_part(part)
            if text:
                body["text"] = text
        elif content_type == "text/html":
            html = _decode_text_part(part)
            if html:
                body["html"] = html

    return body


def _extract_attachments(msg) -> list:
    """
    Extracts attachment metadata (not the content — that will be handled by the attachment_analyzer).
    """
    attachments = []

    for part in msg.walk():
        if not _is_attachment(part):
            continue
        attachments.append({
            "filename": decode_header_value(part.get_filename("unknown")),
            "content_type": part.get_content_type(),
            "payload": part.get_payload(decode=True),  # raw bytes
        })

    return attachments
