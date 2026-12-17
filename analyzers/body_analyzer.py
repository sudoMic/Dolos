import re
import requests
from bs4 import BeautifulSoup
from analyzers.brands import check_brand_in_domain, check_typosquatting
from analyzers.domains import parse_host
from urllib.parse import parse_qs, unquote, urlsplit

# Request timeout for HTTP calls
REQUEST_TIMEOUT = 10

# Neutral user agent
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
}

# Known URL shorteners
URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "short.link", "rebrand.ly", "cutt.ly", "is.gd", "buff.ly",
]

# Phishing keywords with weight scores
PHISHING_KEYWORDS = {
    # Urgency
    "urgente": 10, "urgent": 10, "immediatamente": 10, "immediately": 10,
    "entro 24 ore": 15, "within 24 hours": 15, "scaduto": 10, "expired": 10,
    "sospeso": 10, "suspended": 10, "bloccato": 10, "blocked": 10,
    # Credentials
    "verifica le tue credenziali": 20, "verify your credentials": 20,
    "conferma la tua password": 20, "confirm your password": 20,
    "aggiorna i tuoi dati": 15, "update your information": 15,
    "accedi al tuo account": 10, "sign in to your account": 10,
    # Threats
    "il tuo account sarà chiuso": 20, "your account will be closed": 20,
    "attività sospetta": 15, "suspicious activity": 15,
    "accesso non autorizzato": 15, "unauthorized access": 15,
    # Prizes / offers
    "hai vinto": 15, "you have won": 15,
    "clicca qui": 5, "click here": 5,
    # Sextortion / extortion
    "bitcoin wallet": 25, "btc": 10,
    "transfer me": 20, "send me": 10,
    "recorded you": 25, "your webcam": 25,
    "masturbat": 25, "porn": 15,
    "i have access to": 20, "remote access trojan": 30,
    "do not contact police": 25, "do not try to find": 20,
    "cryptocurrency": 10, "i hacked": 25, "i gained access": 20,
}

# Static assets are not worth a request (and not worth API quota)
RESOURCE_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".css", ".woff", ".woff2")


def is_resource_url(url: str) -> bool:
    """True for image and static asset URLs (checked on the path, query ignored)."""
    parts = _split_authority(url)
    path = parts.path.lower() if parts else url.lower()
    return path.endswith(RESOURCE_EXTENSIONS)


def analyze_body(body: dict, resolve: bool = True, extra_html: list = None) -> dict:
    """
    Analyze the email body and return extracted URLs,
    redirect results and keyword score.

    With resolve=False no request is made: URLs are analyzed as written.
    extra_html: markup of HTML attachments, analyzed like the message's own HTML.
    """
    text = body.get("text", "")
    html = body.get("html", "")
    subject = body.get("subject", "")

    extra_html = extra_html or []
    urls = _extract_urls(text, html)
    for document in extra_html:
        for url in _extract_urls("", document):
            if url not in urls:
                urls.append(url)
    resolved_urls = _resolve_urls(urls, resolve=resolve)
    keyword_results = _keyword_scoring(" ".join([subject, text, html] + extra_html))

    anomalies = _collect_anomalies(resolved_urls, keyword_results)

    return {
        "urls": resolved_urls,
        "keyword_scoring": keyword_results,
        "anomalies": anomalies,
    }


def _extract_urls(text: str, html: str) -> list:
    """
    Extract URLs from plain text and HTML.
    Uses regex for plain text, BeautifulSoup for HTML
    to also catch URLs hidden in tags.
    """
    urls = {}  # dict keeps the order in which URLs appear (a set would shuffle it)

    # Regex for URLs in plain text
    url_pattern = re.compile(
        r'https?://[^\s<>"\'{}|\\^`\[\]]+'
    )
    for match in url_pattern.findall(text):
        urls[_strip_trailing_punctuation(match)] = None

    # BeautifulSoup for HTML
    if html:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup.find_all(["a", "img", "form", "iframe", "script"]):
            for attr in ["href", "src", "action"]:
                val = tag.get(attr, "")
                if val.lower().startswith(("http://", "https://")):
                    urls[val.strip()] = None

    # Extract URLs embedded in query parameters
    for url in list(urls):
        for embedded in _extract_urls_from_params(url):
            urls[embedded] = None

    return list(urls)


def _strip_trailing_punctuation(url: str) -> str:
    """
    Drop sentence punctuation glued to a URL found in plain text
    ("see http://x.com/a." or "(http://x.com/a)"). A closing parenthesis is kept
    only when the URL itself contains the opening one.
    """
    while url:
        last = url[-1]
        if last in ".,;:!?'\"*":
            url = url[:-1]
        elif last == ")" and url.count("(") < url.count(")"):
            url = url[:-1]
        else:
            break
    return url


def _resolve_urls(urls: list, resolve: bool = True) -> list:
    """
    Follow redirects for each URL and return the final destination.
    Detects and flags URL shorteners.
    """
    resolved = []

    for url in urls:
        domain = _extract_domain(url)
        is_shortener = _is_shortener(domain)

        entry = {
            "original": url,
            "final": url,
            "domain": domain,
            "has_userinfo": _has_userinfo(url),
            "is_shortener": is_shortener,
            "redirect_chain": [],
            "error": None,
        }

        if not resolve:
            entry["resolved"] = False
        elif is_resource_url(url):
            entry["resolved"] = False
            entry["skipped"] = "resource"
        else:
            entry["resolved"] = True
            _follow_redirects(entry)

        resolved.append(entry)

    return resolved


def _follow_redirects(entry: dict) -> None:
    """Fill the entry with the redirect chain, or with an error label."""
    try:
        # the context manager closes the connection (stream=True keeps it open otherwise)
        with requests.get(
            entry["original"],
            headers=HEADERS,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
            stream=True,  # don't download the body
        ) as response:
            entry["redirect_chain"] = [r.url for r in response.history]
            entry["final"] = response.url
            entry["final_domain"] = _extract_domain(response.url)

    except requests.exceptions.Timeout:
        entry["error"] = "timeout"
    except requests.exceptions.SSLError:
        # certificate problem: the host answered, so it is not "unreachable"
        entry["error"] = "ssl_error"
    except requests.exceptions.ConnectionError:
        entry["error"] = "connection_error"
    except Exception as e:
        entry["error"] = str(e)


def _split_authority(url: str):
    """
    Split a URL the way a browser reads it: a backslash ends the authority like a slash.
    Returns the SplitResult or None when the URL cannot be parsed.
    """
    scheme_end = url.find("://")
    if scheme_end != -1:
        head, rest = url[: scheme_end + 3], url[scheme_end + 3:]
        cut = len(rest)
        for ch in "/?#":
            pos = rest.find(ch)
            if pos != -1:
                cut = min(cut, pos)
        authority, tail = rest[:cut].replace("\\", "/"), rest[cut:]
        slash = authority.find("/")
        if slash != -1:
            authority, tail = authority[:slash], authority[slash:] + tail
        url = head + authority + tail
    try:
        return urlsplit(url)
    except ValueError:
        return None


def _extract_domain(url: str) -> str:
    """
    Hostname of a URL: no port, no user:password@, percent-escapes decoded,
    punycode decoded, lowercase.
    """
    parts = _split_authority(url)
    if parts is None:
        return ""
    try:
        hostname = parts.hostname
    except ValueError:
        return ""
    if not hostname:
        return ""
    host = parse_host(unquote(hostname))
    return host.name if host else hostname.lower()


def _has_userinfo(url: str) -> bool:
    """True for http://paypal.com@evil.com style URLs (the part before @ is not the host)."""
    parts = _split_authority(url)
    if parts is None:
        return False
    return "@" in parts.netloc


def _is_shortener(domain: str) -> bool:
    host = parse_host(domain)
    return bool(host) and host.registrable_or_name in URL_SHORTENERS


def _keyword_scoring(text: str) -> dict:
    """
    Search for phishing keywords in text and compute a score.
    """
    text_lower = text.lower()
    found = []
    total_score = 0

    for keyword, score in PHISHING_KEYWORDS.items():
        if keyword in text_lower:
            found.append({
                "keyword": keyword,
                "score": score,
            })
            total_score += score

    return {
        "found": found,
        "total_score": total_score,
    }
    
def _extract_urls_from_params(url: str) -> list:
    """
    Extract URLs embedded in query parameters (e.g. ?url=http://..., ?redirect=http://...)
    """
    try:
        parsed = urlsplit(url)
        params = parse_qs(parsed.query)
        embedded = []
        for key, values in params.items():
            if key.lower() in ("url", "redirect", "next", "goto", "return", "returnurl", "dest"):
                for v in values:
                    if v.startswith("http"):
                        embedded.append(v)
        return embedded
    except Exception:
        return []


def _collect_anomalies(resolved_urls: list, keyword_results: dict) -> list:
    """
    Build anomaly list from suspicious URLs and phishing keywords.
    """
    anomalies = []

    # URLs that could not be reached during resolution
    unreachable = set(u["original"] for u in resolved_urls if u.get("error") == "connection_error")

    for url_data in resolved_urls:
        original_domain = url_data.get("domain", "")
        
        if url_data["is_shortener"]:
            anomalies.append({
                "type": "URL_SHORTENER",
                "description": f"URL shortener detected: {url_data['original']} → {url_data['final']}",
                "severity": "medium",
                "score": 15,
            })

        elif url_data.get("redirect_chain") and len(url_data["redirect_chain"]) > 2:
            # Flag only long redirect chains (>2 hops) on non-obvious domains
            anomalies.append({
                "type": "URL_REDIRECT",
                "description": f"Redirect chain ({len(url_data['redirect_chain'])} hop): {url_data['original']} → {url_data['final']}",
                "severity": "low",
                "score": 5,
            })
            
        # Suspicious domain structure
        if original_domain and _is_suspicious_domain(original_domain):
            anomalies.append({
                "type": "SUSPICIOUS_DOMAIN",
                "description": f"Suspicious domain pattern: {original_domain}",
                "severity": "high",
                "score": 10,
            })
            
        # Unreachable URL (connection error during resolution)
        if url_data["original"] in unreachable:
            embedded = _extract_urls_from_params(url_data["original"])
            # wrapper link: skip if its destination is already flagged
            if not any(e in unreachable for e in embedded):
                anomalies.append({
                    "type": "UNREACHABLE_URL",
                    "description": f"Unreachable URL (connection error): {url_data['original'][:80]}",
                    "severity": "medium",
                    "score": 15,
                })
        
        if url_data.get("error") == "ssl_error":
            anomalies.append({
                "type": "URL_SSL_ERROR",
                "description": f"TLS certificate error: {url_data['original'][:80]}",
                "severity": "low",
                "score": 10,
            })

        # user@host: the visible "host" before the @ is only a decoy
        if url_data.get("has_userinfo"):
            anomalies.append({
                "type": "URL_USERINFO",
                "description": f"URL with credentials-style prefix (real host is {original_domain}): {url_data['original'][:80]}",
                "severity": "high",
                "score": 30,
            })

        # Homograph / typosquatting check on URL domain
        final_domain = url_data.get("final_domain") or original_domain
        for check_domain in dict.fromkeys([original_domain, final_domain]):
            if not check_domain:
                continue
            squatting = check_typosquatting(check_domain)
            if not squatting:
                brand = check_brand_in_domain(check_domain)
                if brand:
                    anomalies.append({
                        "type": "URL_BRAND_IN_DOMAIN",
                        "description": f"URL domain '{check_domain}' contains the brand '{brand[0]['name']}' but does not belong to it ({brand[0]['kind']})",
                        "severity": "high",
                        "score": 20,
                    })
                    break
            if squatting:
                best = squatting[0]
                is_homograph = best.get("homograph", False)
                anomalies.append({
                    "type": "URL_HOMOGRAPH" if is_homograph else "URL_TYPOSQUATTING",
                    "description": f"URL domain '{check_domain}' {'homograph attack' if is_homograph else 'similar'} to '{best['brand']}' (distance: {best['distance']})",
                    "severity": "critical" if is_homograph else "high",
                    "score": 40 if is_homograph else 20,
                })
                break   

    if keyword_results["total_score"] > 0:
        anomalies.append({
            "type": "PHISHING_KEYWORDS",
            "description": f"Phishing keywords found: {[k['keyword'] for k in keyword_results['found']]}",
            "severity": "medium",
            "score": keyword_results["total_score"],
        })

    return anomalies
    
    
def _is_suspicious_domain(domain: str) -> bool:
    """
    Detect domains built to look legitimate but containing suspicious patterns.
    """
    # Numbers mixed with brand-like words
    suspicious_patterns = [
        r'\d+[a-z]+\d+',           # numbers-letters-numbers: blog1seguiment2
        r'[a-z]+-[a-z]+-[a-z]+-',  # too many hyphenated segments
        r'(secure|login|account|verify|update|banking|bank|pagamento|atendimento)[0-9]',
    ]
    for pattern in suspicious_patterns:
        if re.search(pattern, domain, re.IGNORECASE):
            return True
    # Unusual TLDs combined with brand-like words
    suspicious_tlds = [".me", ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click"]
    for tld in suspicious_tlds:
        if domain.endswith(tld):
            return True
    return False
    
    
    
