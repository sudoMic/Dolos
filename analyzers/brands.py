"""Brand registry and lookalike assessment of a hostname."""
from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache

import yaml
from Levenshtein import distance as levenshtein_distance

from analyzers.domains import Host, parse_host

_BRANDS_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "brands.yaml")

# Characters from other scripts that render like a Latin letter.
CONFUSABLES = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ѕ": "s", "ԁ": "d", "ј": "j", "һ": "h", "ԛ": "q", "ԝ": "w",
    "ӏ": "l", "ь": "b", "ё": "e", "к": "k", "т": "t", "м": "m", "н": "h",
    # Greek
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "ι": "i", "κ": "k", "υ": "u",
    "ϲ": "c", "τ": "t", "χ": "x",
    # Latin extensions
    "ı": "i", "ɑ": "a", "ɡ": "g", "ɩ": "i", "ʏ": "y",
}  # fmt: skip

MIN_TOKEN = 3
MIN_SUBSTRING_BRAND = 6

# Deceptive words appended to a brand ("paypal-login.com")
STRIP_SUFFIXES = ["-secure", "-login", "-verify", "-support", "-official",
                  "-account", "-update", "-service", "-online", "-web",
                  "-notifications", "-alert", "-confirm", "-help", "-center"]


def fold(text: str) -> str:
    return "".join(CONFUSABLES.get(c, c) for c in text)


def max_distance(base: str) -> int:
    """Largest edit distance still treated as a typo of a brand label of this length.

    Short names need a stricter limit, otherwise unrelated domains match
    (ups.com / ibm.com -> x.com, aol.com -> dhl.com).
    """
    n = len(base)
    if n <= 3:
        return 0
    if n <= 5:
        return 1
    if n <= 8:
        return 2
    return 3


@dataclass(frozen=True)
class Brand:
    name: str
    domains: tuple

    @property
    def primary(self) -> str:
        return self.domains[0]


@dataclass(frozen=True)
class BrandRegistry:
    brands: tuple
    neutral_domains: frozenset
    official_domains: frozenset


@lru_cache(maxsize=1)
def brand_registry() -> BrandRegistry:
    with open(_BRANDS_PATH, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    brands = []
    seen = set()
    for entry in data["brands"]:
        name = str(entry["name"]).lower()
        if name in seen:
            raise ValueError(f"duplicate brand {name!r}")
        seen.add(name)
        domains = tuple(str(d).lower() for d in entry["domains"])
        if not domains:
            raise ValueError(f"brand {name!r} has no official domain")
        brands.append(Brand(name, domains))
    neutral = frozenset(str(d).lower() for d in data["neutral_domains"])
    official = frozenset(d for b in brands for d in b.domains)
    return BrandRegistry(tuple(brands), neutral, official)


def _is_exempt(host: Host, registry: BrandRegistry) -> bool:
    reg = host.registrable_or_name
    return reg in registry.neutral_domains or reg in registry.official_domains


def check_typosquatting(domain: str) -> list:
    """Brands that the registrable label of `domain` imitates (typo, homograph, suffix)."""
    host = parse_host(domain)
    if host is None or host.is_ip:
        return []
    registry = brand_registry()
    if _is_exempt(host, registry):
        return []

    base = host.registrable_label
    folded = fold(base)
    normalized = folded
    for suffix in STRIP_SUFFIXES:
        while normalized.endswith(suffix):
            normalized = normalized[: -len(suffix)]

    suspicious = []
    for brand in registry.brands:
        if normalized == brand.name and base != brand.name:
            return [{
                "brand": brand.primary,
                "distance": 0,
                # homograph only if lookalike characters were actually replaced,
                # otherwise the match comes from suffix stripping (paypal-login)
                "homograph": folded != base,
            }]
        dist = levenshtein_distance(normalized, brand.name)
        if 0 < dist <= max_distance(brand.name):
            suspicious.append({"brand": brand.primary, "distance": dist})

    suspicious.sort(key=lambda x: x["distance"])
    return suspicious


def check_brand_in_domain(domain: str) -> list:
    """A brand name used as a word inside a domain that does not belong to the brand.

    Catches paypal-pagamenti.com, amazon-rimborsi.com, paypal.secure-login.example.tk
    and paypal.tk (same label on a different registrable domain).
    """
    host = parse_host(domain)
    if host is None or host.is_ip:
        return []
    registry = brand_registry()
    if _is_exempt(host, registry):
        return []

    reg_label = fold(host.registrable_label)
    sub_labels = [fold(label) for label in host.subdomain_labels]
    found = []
    for brand in registry.brands:
        if len(brand.name) < MIN_TOKEN:
            continue
        kind = ""
        if reg_label == brand.name:
            kind = "exact"
        elif brand.name in reg_label.split("-"):
            kind = "token"
        elif any(brand.name in label.split("-") for label in sub_labels):
            kind = "subdomain"
        elif len(brand.name) >= MIN_SUBSTRING_BRAND and (
            brand.name in reg_label or any(brand.name in label for label in sub_labels)
        ):
            kind = "substring"
        if kind:
            found.append({"brand": brand.primary, "kind": kind, "name": brand.name})
    return found


def registrable_domain(address_or_host: str) -> str:
    """eTLD+1 of a hostname, or the normalized hostname when there is none."""
    host = parse_host(address_or_host)
    return host.registrable_or_name if host else (address_or_host or "").lower()
