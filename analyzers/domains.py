"""Hostname normalization with a bundled Public Suffix List.

Everything here is offline: the list is read from data/public_suffix_list.dat
(MPL-2.0, see the header of the file), never from the network.
"""
from __future__ import annotations

import ipaddress
import os
import unicodedata
from dataclasses import dataclass
from functools import lru_cache

MAX_LABEL = 63
MAX_HOST = 253

_PSL_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "public_suffix_list.dat")


@dataclass(frozen=True)
class Host:
    """A hostname in the form used for comparisons.

    `name` is lowercase Unicode (punycode labels decoded, NFKC applied).
    `registrable` is the eTLD+1 from the Public Suffix List, or None when the host
    is itself a public suffix or has a single label.
    """

    name: str
    registrable: str | None
    suffix: str | None
    punycode: bool
    is_ip: bool = False

    @property
    def labels(self) -> tuple:
        return tuple(self.name.split("."))

    @property
    def registrable_or_name(self) -> str:
        return self.registrable or self.name

    @property
    def registrable_label(self) -> str:
        return self.registrable_or_name.split(".", 1)[0]

    @property
    def subdomain_labels(self) -> tuple:
        if not self.registrable:
            return ()
        extra = len(self.labels) - len(self.registrable.split("."))
        return self.labels[:extra]


class PublicSuffixList:
    def __init__(self, text: str) -> None:
        self._rules: set = set()
        self._wildcards: set = set()
        self._exceptions: set = set()
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            rule = line.split()[0].lower()
            if rule.startswith("!"):
                self._exceptions.add(rule[1:])
            elif rule.startswith("*."):
                self._wildcards.add(rule[2:])
            else:
                self._rules.add(rule)

    def suffix_length(self, labels: tuple) -> int:
        """Number of trailing labels that form the public suffix."""
        n = len(labels)
        for i in range(n):
            tail = ".".join(labels[i:])
            if tail in self._exceptions:
                return n - i - 1
            if tail in self._rules:
                return n - i
            if i + 1 < n and ".".join(labels[i + 1:]) in self._wildcards:
                return n - i
        return 1  # default rule "*"


@lru_cache(maxsize=1)
def public_suffix_list() -> PublicSuffixList:
    with open(_PSL_PATH, encoding="utf-8") as f:
        return PublicSuffixList(f.read())


def _decode_label(label: str) -> tuple:
    if not label.startswith("xn--"):
        return label, False
    try:
        return label[4:].encode("ascii").decode("punycode"), True
    except (UnicodeError, ValueError):
        return label, True


def parse_host(raw) -> Host | None:
    """Normalize a hostname taken from an address or a URL authority.

    Returns None for values that cannot be a hostname.
    """
    if not raw:
        return None
    host = raw.strip().strip("[]<>").rstrip(".")
    host = unicodedata.normalize("NFKC", host).lower()
    host = host.replace("\u3002", ".")  # ideographic full stop
    if not host or len(host) > MAX_HOST or any(c.isspace() or c in "/\\@?#" for c in host):
        return None
    try:
        ipaddress.ip_address(host)
        return Host(host, None, None, False, True)
    except ValueError:
        pass
    if ":" in host:
        return None
    labels = []
    punycode = False
    for label in host.split("."):
        if not label or len(label) > MAX_LABEL:
            return None
        decoded, was_puny = _decode_label(label)
        labels.append(decoded)
        punycode = punycode or was_puny
    labels_t = tuple(labels)
    n = len(labels_t)
    suffix_len = public_suffix_list().suffix_length(labels_t)
    suffix = ".".join(labels_t[n - suffix_len:]) if suffix_len else None
    registrable = ".".join(labels_t[n - suffix_len - 1:]) if n > suffix_len else None
    return Host(".".join(labels_t), registrable, suffix, punycode)
