import base64
import ipaddress
import os

import requests
from dotenv import load_dotenv

load_dotenv()

# Timeout for all requests
TIMEOUT = 10

# Result statuses used by every lookup
#   ok            the service answered and the object is known
#   not_found     the service answered: no record of this object
#   not_checked   no request was made (missing key, opt-in feature off, quota exhausted)
#   rate_limited  the service refused because of its quota (HTTP 429)
#   error         the request failed, or the key was rejected


def _key(name: str) -> str:
    # read at call time so that a key set after import (or in tests) is honored
    return os.getenv(name, "").strip()


def _not_checked(reason: str) -> dict:
    return {"found": False, "status": "not_checked", "reason": reason}


def _http_failure(response) -> dict:
    if response.status_code == 429:
        return {"found": False, "status": "rate_limited", "error": "HTTP 429 (quota exceeded)"}
    if response.status_code in (401, 403):
        return {"found": False, "status": "error",
                "error": f"HTTP {response.status_code} (API key missing or rejected)"}
    return {"found": False, "status": "error", "error": f"HTTP {response.status_code}"}


def _vt_headers() -> dict:
    return {"x-apikey": _key("VIRUSTOTAL_API_KEY")}


def _vt_stats(response) -> dict:
    stats = response.json()["data"]["attributes"]["last_analysis_stats"]
    return {
        "found": True,
        "status": "ok",
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "total": sum(stats.values()),
    }


def lookup_hash(sha256: str) -> dict:
    """
    Look up a SHA256 hash on VirusTotal.
    Returns the number of engines flagging it as malicious.
    """
    if not _key("VIRUSTOTAL_API_KEY"):
        return _not_checked("VIRUSTOTAL_API_KEY not set")
    try:
        url = f"https://www.virustotal.com/api/v3/files/{sha256}"
        response = requests.get(url, headers=_vt_headers(), timeout=TIMEOUT)

        if response.status_code == 404:
            return {"found": False, "status": "not_found", "malicious": 0, "total": 0}
        if response.status_code == 200:
            return _vt_stats(response)
        return _http_failure(response)

    except Exception as e:
        return {"found": False, "status": "error", "error": str(e)}


def lookup_url(url: str, submit: bool = False) -> dict:
    """
    Look up a URL on VirusTotal.
    VT requires the URL encoded as base64 URL-safe without padding.

    An unknown URL is only reported as not_found. It is sent to VirusTotal for
    scanning only when submit=True: submission hands the URL (which can carry
    the recipient's identifier) to a third party and makes it visible to its customers.
    """
    if not _key("VIRUSTOTAL_API_KEY"):
        return _not_checked("VIRUSTOTAL_API_KEY not set")
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        response = requests.get(endpoint, headers=_vt_headers(), timeout=TIMEOUT)

        if response.status_code == 404:
            if submit:
                return _submit_url_to_vt(url)
            return {"found": False, "status": "not_found", "malicious": 0, "total": 0}
        if response.status_code == 200:
            return _vt_stats(response)
        return _http_failure(response)

    except Exception as e:
        return {"found": False, "status": "error", "error": str(e)}


def _submit_url_to_vt(url: str) -> dict:
    """
    Submit a URL to VirusTotal for first-time scanning.
    Returns pending: analysis takes time.
    """
    try:
        response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=_vt_headers(),
            data={"url": url},
            timeout=TIMEOUT,
        )
        if response.status_code == 200:
            return {"found": False, "status": "submitted_for_analysis"}
        failure = _http_failure(response)
        failure["error"] = "submission failed: " + failure["error"]
        return failure
    except Exception as e:
        return {"found": False, "status": "error", "error": str(e)}


def lookup_ip(ip: str) -> dict:
    """
    Check an IP address on AbuseIPDB.
    Returns abuse confidence score and country.
    """
    key = _key("ABUSEIPDB_API_KEY")
    if not key:
        return _not_checked("ABUSEIPDB_API_KEY not set")
    try:
        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=TIMEOUT,
        )

        if response.status_code == 200:
            data = response.json()["data"]
            return {
                "found": True,
                "status": "ok",
                "abuse_confidence": data.get("abuseConfidenceScore", 0),
                "country": data.get("countryCode", ""),
                "total_reports": data.get("totalReports", 0),
                "isp": data.get("isp", ""),
                "is_public": data.get("isPublic", True),
            }
        return _http_failure(response)

    except Exception as e:
        return {"found": False, "status": "error", "error": str(e)}


def lookup_ip_urlhaus(ip: str) -> dict:
    """
    Check an IP address on URLhaus (abuse.ch).
    The API requires an Auth-Key (free abuse.ch account): without it every
    request fails, so no request is made.
    """
    key = _key("URLHAUS_API_KEY")
    if not key:
        return _not_checked("URLHAUS_API_KEY not set")
    try:
        response = requests.post(
            "https://urlhaus-api.abuse.ch/v1/host/",
            headers={"Auth-Key": key},
            data={"host": ip},
            timeout=TIMEOUT,
        )

        if response.status_code == 200:
            data = response.json()
            status = data.get("query_status")
            if status in ("no_results", "invalid_host"):
                return {"found": False, "status": "not_found"}
            if status != "ok":
                return {"found": False, "status": "error", "error": f"query_status {status}"}
            return {
                "found": True,
                "status": "ok",
                "urls_count": len(data.get("urls", [])),
                "blacklists": data.get("blacklists", {}),
            }
        return _http_failure(response)

    except Exception as e:
        return {"found": False, "status": "error", "error": str(e)}


def missing_keys() -> list:
    """Names of the API keys that are not configured."""
    names = ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "URLHAUS_API_KEY")
    return [n for n in names if not _key(n)]


def enrich_email(header_analysis: dict, body_analysis: dict, attachment_analysis: dict,
                 vt_submit: bool = False) -> dict:
    """
    Main enrichment function.
    Takes analyzer results and adds context from external sources.

    Lookups that could not be made (no key, quota exhausted, error) are listed in
    "warnings" and carry status not_checked / rate_limited / error: they are never
    reported as clean.
    """
    enrichment = {
        "ip_lookup": None,
        "attachment_hashes": [],
        "url_lookups": [],
        "anomalies": [],
        "warnings": [],
    }
    vt_blocked = False  # set after the first 429: stop spending requests

    def vt_call(func, *args, **kwargs):
        nonlocal vt_blocked
        if vt_blocked:
            return _not_checked("VirusTotal quota exhausted earlier in this run")
        result = func(*args, **kwargs)
        if result.get("status") == "rate_limited":
            vt_blocked = True
            enrichment["warnings"].append(
                "VirusTotal rate limit reached (free tier: 4 requests/minute); "
                "remaining lookups were skipped"
            )
        return result

    for name in missing_keys():
        enrichment["warnings"].append(f"{name} not set: that lookup was not performed")

    # Sender IP lookup from Received chain
    sender_ip = _extract_sender_ip(header_analysis)
    if sender_ip:
        abuseipdb = lookup_ip(sender_ip)
        urlhaus = lookup_ip_urlhaus(sender_ip)
        enrichment["ip_lookup"] = {
            "ip": sender_ip,
            "abuseipdb": abuseipdb,
            "urlhaus": urlhaus,
        }
        for service, result in (("AbuseIPDB", abuseipdb), ("URLhaus", urlhaus)):
            if result.get("status") in ("error", "rate_limited"):
                enrichment["warnings"].append(f"{service}: {result.get('error')}")

        if abuseipdb.get("abuse_confidence", 0) > 25:
            enrichment["anomalies"].append({
                "type": "MALICIOUS_IP",
                "description": f"IP {sender_ip} with abuse score {abuseipdb['abuse_confidence']}% ({abuseipdb.get('country', '')})",
                "severity": "high",
                "score": 30,
            })

        if urlhaus.get("found"):
            enrichment["anomalies"].append({
                "type": "IP_ON_URLHAUS",
                "description": f"IP {sender_ip} found on URLhaus with {urlhaus.get('urls_count', 0)} malicious URL",
                "severity": "critical",
                "score": 50,
            })

    # Attachment hash lookup on VirusTotal
    for att in attachment_analysis.get("attachments", []):
        sha256 = att["hashes"]["sha256"]
        vt_result = vt_call(lookup_hash, sha256)
        enrichment["attachment_hashes"].append({
            "filename": att["filename"],
            "sha256": sha256,
            "virustotal": vt_result,
        })

        if vt_result.get("malicious", 0) > 0:
            enrichment["anomalies"].append({
                "type": "MALICIOUS_HASH",
                "description": f"Attachment '{att['filename']}' flagged by {vt_result['malicious']}/{vt_result['total']} VT engines",
                "severity": "critical",
                "score": 60,
            })

    # Final URL lookup on VirusTotal (skip image/asset URLs)
    for url_data in body_analysis.get("urls", []):
        final_url = url_data.get("final", url_data.get("original", ""))
        if _is_resource_url(final_url):
            continue
        vt_result = vt_call(lookup_url, final_url, submit=vt_submit)
        enrichment["url_lookups"].append({
            "url": final_url,
            "virustotal": vt_result,
        })

        if vt_result.get("malicious", 0) > 0:
            enrichment["anomalies"].append({
                "type": "MALICIOUS_URL",
                "description": f"URL flagged by {vt_result['malicious']}/{vt_result['total']} VT engines: {final_url[:80]}",
                "severity": "critical",
                "score": 60,
            })

    # one line per distinct failure, not one per URL
    enrichment["warnings"] = list(dict.fromkeys(enrichment["warnings"]))
    return enrichment


def _extract_sender_ip(header_analysis: dict) -> str:
    """
    Extract the IP of the first external server from the Received chain.
    """
    chain = header_analysis.get("received_chain", [])
    for hop in chain:
        ip = hop.get("ip", "")
        if ip and not _is_private_ip(ip):
            return ip
    return ""


def _is_private_ip(ip: str) -> bool:
    """True for addresses that are not routable on the public internet (IPv4 and IPv6)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not addr.is_global


def _is_resource_url(url: str) -> bool:
    """
    Exclude image and static asset URLs from VT lookup
    to avoid wasting API quota.
    """
    from analyzers.body_analyzer import is_resource_url
    return is_resource_url(url)
