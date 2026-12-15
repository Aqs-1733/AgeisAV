"""Offline development triage only. Never submit links or alter scanner verdicts."""
from collections import defaultdict
import hashlib
import re
from urllib.parse import urlsplit


LINK = re.compile(rb"/URI\s{0,16}\((https?://[^()\s]{1,2048})\)", re.I)


def directory_key(data):
    """Call inside a restricted worker. Only inspect literal URI actions."""
    if len(data) > 1024**2 or not data.startswith(b"%PDF-"):
        return None
    hosts = set()
    target = None
    count = 0
    for count, match in enumerate(LINK.finditer(data), 1):
        if count > 512:
            return None
        try:
            url = urlsplit(match[1].decode("ascii"))
            host = url.hostname
        except ValueError:
            return None
        if not host:
            return None
        if url.path.lower().endswith(".pdf"):
            hosts.add(host)
        elif target is None:
            target = url
        else:
            return None
    if count < 12 or len(hosts) < 2 or not target or target.hostname in hosts:
        return None
    name, _, value = target.query.partition("=")
    if not name or not value:
        return None
    # Keep the digest private too. Common host and query names can be guessed.
    return hashlib.sha256((target.hostname + "\0" + name).encode("ascii")).hexdigest()


def review_counts(reference, current):
    """Rows are (sha256, verdict, directory_key). Return support in current order."""
    known = set()
    alerts = defaultdict(set)
    for digest, verdict, key in reference:
        known.add(digest)
        if key and verdict in ("suspicious", "malicious"):
            alerts[key].add(digest)
    result = []
    for digest, verdict, key in current:
        support = len(alerts.get(key, ()))
        eligible = digest not in known and verdict == "undetermined" and support >= 3
        result.append(support if eligible else 0)
        known.add(digest)
    return result
