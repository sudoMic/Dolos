import ipaddress


def _public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def build_json(filename, version, headers, header_analysis, body_analysis,
               attachment_analysis, enrichment, score_result) -> dict:
    """
    Structured result for pipelines: verdict, evidence and the indicators of
    compromise (IOCs) a SOC would feed to blocklists or a SIEM.
    """
    urls = []
    for u in body_analysis["urls"]:
        urls.append({
            "original": u["original"],
            "final": u.get("final", u["original"]),
            "domain": u.get("domain", ""),
            "redirect_chain": u.get("redirect_chain", []),
            "is_shortener": u.get("is_shortener", False),
            "has_userinfo": u.get("has_userinfo", False),
            "resolved": u.get("resolved", False),
            "error": u.get("error"),
        })

    chain = [
        {k: hop[k] for k in ("from_host", "by_host", "timestamp", "ip")}
        for hop in header_analysis.get("received_chain", [])
    ]
    sender_ip = ""
    if enrichment.get("ip_lookup"):
        sender_ip = enrichment["ip_lookup"]["ip"]
    else:
        for hop in chain:
            if hop["ip"] and _public_ip(hop["ip"]):
                sender_ip = hop["ip"]
                break

    return {
        "tool": {"name": "dolos", "version": version},
        "file": filename,
        "score": score_result["score"],
        "verdict": score_result["verdict"],
        "anomalies": score_result["anomalies"],
        "header": {
            "authentication": header_analysis["authentication"],
            "sender": header_analysis["sender"],
            "subject": headers.get("subject", ""),
            "message_id": headers.get("message_id", ""),
            "received_chain": chain,
            "sender_ip": sender_ip,
        },
        "body": {
            "urls": urls,
            "keywords": body_analysis["keyword_scoring"]["found"],
            "keyword_score": body_analysis["keyword_scoring"]["total_score"],
        },
        "enrichment": enrichment,
        "attachments": attachment_analysis["attachments"],
        "iocs": _iocs(urls, chain, sender_ip, attachment_analysis),
    }


def _iocs(urls, chain, sender_ip, attachment_analysis) -> dict:
    url_values = []
    domains = []
    for u in urls:
        for value in (u["original"], u["final"]):
            if value not in url_values:
                url_values.append(value)
        # full host names: that is what a blocklist or proxy rule needs
        if u["domain"] and u["domain"] not in domains:
            domains.append(u["domain"])
    ips = []
    if sender_ip:
        ips.append(sender_ip)
    for hop in chain:
        if hop["ip"] and _public_ip(hop["ip"]) and hop["ip"] not in ips:
            ips.append(hop["ip"])
    hashes = [
        {"filename": a["filename"], "sha256": a["hashes"]["sha256"], "md5": a["hashes"]["md5"]}
        for a in attachment_analysis["attachments"]
    ]
    return {"urls": url_values, "domains": domains, "ips": ips, "files": hashes}
