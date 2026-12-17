import ipaddress
import re

from Levenshtein import distance as levenshtein_distance

from analyzers.brands import (
    check_brand_in_domain,
    check_typosquatting,
    max_distance,
    registrable_domain,
)
from analyzers.domains import parse_host


# Kept under the old name: the body analyzer and external code import it
_check_typosquatting = check_typosquatting
_max_distance = max_distance


def analyze_headers(headers: dict) -> dict:
    """
    Analyze headers extracted by the parser and return
    structured results and anomalies.
    """
    results = {
        "authentication": _parse_authentication(headers),
        "sender": _analyze_sender(headers),
        "received_chain": _analyze_received_chain(headers),
        "anomalies": [],
    }

    # Collect all anomalies found
    results["anomalies"] = _collect_anomalies(results)

    return results


def _parse_authentication(headers: dict) -> dict:
    """
    Extract SPF, DKIM, DMARC results from the
    Authentication-Results header string.
    """
    auth_str = headers.get("authentication_results", "")
    received_spf = headers.get("received_spf", "")

    auth = {
        "spf": _extract_auth_result(auth_str, "spf") or _extract_spf_from_received(received_spf),
        "dkim": _extract_auth_result(auth_str, "dkim"),
        "dmarc": _extract_auth_result(auth_str, "dmarc"),
    }

    return auth


def _extract_auth_result(auth_str: str, protocol: str) -> str:
    """
    Extract the result (pass/fail/none/...) of a protocol
    from the Authentication-Results header string.
    """
    pattern = rf"{protocol}=(\w+)"
    match = re.search(pattern, auth_str, re.IGNORECASE)
    return match.group(1).lower() if match else "none"


def _extract_spf_from_received(received_spf: str) -> str:
    """
    Fallback: extract SPF from the Received-SPF header if not
    present in Authentication-Results.
    """
    match = re.match(r"(\w+)", received_spf.strip(), re.IGNORECASE)
    return match.group(1).lower() if match else "none"


def _analyze_sender(headers: dict) -> dict:
    """
    Analyze the sender: split display name and address,
    compare with Reply-To and Return-Path, detect typosquatting.
    """
    from_raw = headers.get("from", "")
    reply_to = headers.get("reply_to", "")
    return_path = headers.get("return_path", "")

    display_name, from_address = _parse_address(from_raw)
    from_domain = _extract_domain(from_address)

    _, reply_to_address = _parse_address(reply_to)
    reply_to_domain = _extract_domain(reply_to_address)

    return_path_domain = _extract_domain(return_path)

    typosquatting = check_typosquatting(from_domain)
    brand_in_domain = [] if typosquatting else check_brand_in_domain(from_domain)
    from_registrable = registrable_domain(from_domain) if from_domain else ""
    reply_to_registrable = registrable_domain(reply_to_domain) if reply_to_domain else ""

    return {
        "display_name": display_name,
        "from_address": from_address,
        "from_domain": from_domain,
        "reply_to_address": reply_to_address,
        "reply_to_domain": reply_to_domain,
        "return_path_domain": return_path_domain,
        "from_registrable": from_registrable,
        "reply_to_registrable": reply_to_registrable,
        # compared on the registrable domain: mail.example.com vs example.com is the same owner
        "reply_to_mismatch": reply_to_registrable != from_registrable and reply_to_registrable != "",
        "typosquatting": typosquatting,
        "brand_in_domain": brand_in_domain,
    }


def _parse_address(raw: str) -> tuple:
    """
    Split display name and email address from a string like
    '"Name" <email@domain.com>' or 'email@domain.com'.
    """
    match = re.match(r'"?([^"<]*)"?\s*<([^>]+)>', raw.strip())
    if match:
        return match.group(1).strip(), match.group(2).strip()
    # No display name, address only
    return "", raw.strip()


def _extract_domain(address: str) -> str:
    """
    Extract the domain from an email address or string containing @.
    """
    match = re.search(r"@([\w.\-]+)", address)
    if not match:
        return ""
    host = parse_host(match.group(1))
    # punycode labels are decoded so that comparisons see what the user sees
    return host.name if host else match.group(1).lower()


def _analyze_received_chain(headers: dict) -> list:
    """
    Analyze the Received chain to reconstruct the email path
    and detect timing anomalies.
    """
    received_list = headers.get("received", [])
    chain = []

    for hop in received_list:
        hop_data = {
            "raw": hop,
            "from_host": _extract_received_from(hop),
            "by_host": _extract_received_by(hop),
            "timestamp": _extract_received_timestamp(hop),
            "ip": _extract_ip(hop),
        }
        chain.append(hop_data)

    return chain


def _extract_received_from(hop: str) -> str:
    match = re.search(r"from\s+([\w.\-\[\]]+)", hop, re.IGNORECASE)
    return match.group(1) if match else ""


def _extract_received_by(hop: str) -> str:
    match = re.search(r"by\s+([\w.\-]+)", hop, re.IGNORECASE)
    return match.group(1) if match else ""


def _extract_received_timestamp(hop: str) -> str:
    # Standard format: "Thu, 26 Mar 2026 05:08:47 +0000"
    match = re.search(
        r"(\w{3},\s+\d{1,2}\s+\w{3}\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+[+-]\d{4})",
        hop
    )
    return match.group(1) if match else ""


def _extract_ip(hop: str) -> str:
    """
    First IP address (IPv4 or IPv6) written in square brackets in a Received hop,
    e.g. [203.0.113.5] or [IPv6:2001:db8::1].
    """
    for candidate in re.findall(r"\[(?:IPv6:)?([0-9a-fA-F:.]+)\]", hop):
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return ""


def _collect_anomalies(results: dict) -> list:
    """
    Collect all anomalies found across sub-modules and return
    them as a structured list with severity and score.
    """
    anomalies = []
    auth = results["authentication"]
    sender = results["sender"]

    # Authentication
    if auth["spf"] not in ("pass", "none"):
        anomalies.append({
            "type": "SPF_FAIL",
            "description": f"SPF result: {auth['spf']}",
            "severity": "high",
            "score": 15,
        })

    if auth["dkim"] not in ("pass", "none"):
        anomalies.append({
            "type": "DKIM_FAIL",
            "description": f"DKIM result: {auth['dkim']}",
            "severity": "high",
            "score": 20,
        })

    if auth["dmarc"] not in ("pass", "none"):
        anomalies.append({
            "type": "DMARC_FAIL",
            "description": f"DMARC result: {auth['dmarc']}",
            "severity": "critical",
            "score": 25,
        })

    # Sender
    if sender["reply_to_mismatch"]:
        reply_domain = sender["reply_to_domain"]
        from_domain = sender["from_domain"]

        reply_base = parse_host(sender["reply_to_registrable"])
        from_base = parse_host(sender["from_registrable"])
        reply_label = reply_base.registrable_label if reply_base else reply_domain
        from_label = from_base.registrable_label if from_base else from_domain
        is_lookalike = levenshtein_distance(reply_label, from_label) <= max_distance(from_label)

        if is_lookalike:
            anomalies.append({
                "type": "REPLY_TO_LOOKALIKE",
                "description": f"Reply-To ({reply_domain}) is a lookalike of sender domain ({from_domain})",
                "severity": "critical",
                "score": 40,
            })
        else:
            anomalies.append({
                "type": "REPLY_TO_MISMATCH",
                "description": f"Reply-To ({reply_domain}) differs from sender domain ({from_domain})",
                "severity": "medium",
                "score": 20,
            })

    if sender["typosquatting"]:
        best = sender["typosquatting"][0]
        is_homograph = best.get("homograph", False)
        anomalies.append({
            "type": "HOMOGRAPH_ATTACK" if is_homograph else "TYPOSQUATTING",
            "description": f"Domain '{sender['from_domain']}' {'homograph attack' if is_homograph else 'similar'} to '{best['brand']}' (distance: {best['distance']})",
            "severity": "critical" if is_homograph else "high",
            "score": 40 if is_homograph else 25,
        })

    if sender.get("brand_in_domain"):
        best = sender["brand_in_domain"][0]
        anomalies.append({
            "type": "BRAND_IN_DOMAIN",
            "description": f"Sender domain '{sender['from_domain']}' contains the brand "
                           f"'{best['name']}' but does not belong to it ({best['kind']})",
            "severity": "high",
            "score": 25,
        })

    return anomalies
