import re
import struct


# A format signature for routing, independent of the filename. Full PDF parsing
# is left to the applicable scanning engines.
PDF_HEADER = re.compile(rb"%PDF-(?:1\.[0-7]|2\.0)[\r\n]")


def static_format(prefix: bytes) -> str | None:
    if prefix.startswith(b"MZ"):
        return "pe"
    if PDF_HEADER.match(prefix):
        return "pdf"
    return None


def require_static_format(data: bytes, *, include_other: bool = False) -> str:
    kind = static_format(data)
    if kind is None:
        if include_other and data:
            return "other"
        raise ValueError("Input is not a supported PE or PDF file")
    return kind


def binary_layout_hint(data: bytes) -> str | None:
    """Identify common containers by structure without extracting their contents."""
    if len(data) >= 112 and re.match(rb"dex\n[0-9]{3}\x00", data):
        if struct.unpack_from("<3I", data, 32) == (len(data), 112, 0x12345678):
            return "dex"
    # Fixed header, at least two deflate bytes and trailer. No reserved flags.
    if len(data) >= 20 and data.startswith(b"\x1f\x8b\x08") and not data[3] & 0xe0:
        return "gzip"
    return zip_layout_hint(data)


def zip_layout_hint(data: bytes) -> str | None:
    """Read bounded classic ZIP directory metadata only. Never use as a verdict."""
    if not data.startswith(b"PK\x03\x04"):
        return None
    end = data.rfind(b"PK\x05\x06", -65557)
    if end < 0 or end + 22 > len(data):
        return None
    disk, start, local, count, size, pos, comment = struct.unpack_from("<4H2IH", data, end + 4)
    if (disk or start or local != count or not 0 < count <= 16384
            or pos + size != end or end + 22 + comment != len(data)):
        return None
    names = set()
    for _ in range(count):
        if pos + 46 > end or not data.startswith(b"PK\x01\x02", pos):
            return None
        length, extra, note = struct.unpack_from("<3H", data, pos + 28)
        pos += 46
        if 0 < length <= 32:
            names.add(data[pos:pos + length])
        pos += length + extra + note
    if pos != end:
        return None
    if {b"AndroidManifest.xml", b"classes.dex"} <= names:
        return "apk"
    if b"[Content_Types].xml" in names:
        for marker, kind in ((b"word/document.xml", "word"), (b"xl/workbook.xml", "excel"),
                             (b"ppt/presentation.xml", "powerpoint")):
            if marker in names:
                return kind
    return "jar" if b"META-INF/MANIFEST.MF" in names else "zip"


def _encoded_script(text: str) -> bool:
    # Conservative lexical check, not a JavaScript interpreter. Reject ambiguous
    # comments and template literals. Only count escapes inside quoted strings.
    if len(text) > 16384 or any(mark in text for mark in ("/*", "//", "<!--", "`")):
        return False
    escapes = 0

    def mask(match):
        nonlocal escapes
        escapes += len(re.findall(r"\\x[0-9a-fA-F]{2}", match[0]))
        return " "

    # Consume unterminated strings through EOF to avoid retrying each escaped quote.
    code = re.sub(r"""'(?:[^'\\]|\\.)*(?:'|\\?\Z)|"(?:[^"\\]|\\.)*(?:"|\\?\Z)""", mask, text, flags=re.S)
    return (escapes >= 16 and len(re.findall(r"\beval\s*\(", code)) >= 2
            and bool(re.search(r"\bfromCharCode\s*\(", code))
            and bool(re.search(r"\bcharCodeAt\s*\(", code)))


def html_review_signals(data: bytes) -> list[str]:
    """Review only. Never execute script or retain form values."""
    if len(data) > 512 * 1024 or b"\0" in data or data.count(b"<") > 4096:
        return []
    if not re.search(rb"<(?:html|form|script)\b", data[:4096], re.I):
        return []
    lower = data.lower()
    check_form = all(token in lower for token in (b"<form", b"password", b"@", b"http"))
    check_script = all(token in lower for token in (b"<script", b"\\x", b"eval", b"fromcharcode", b"charcodeat"))
    if not check_form and not check_script:
        return []
    from html.parser import HTMLParser

    class Page(HTMLParser):
        active = found = inline = encoded = False

        def handle_starttag(self, tag, attrs):
            if tag == "script" and check_script:
                fields = dict(attrs)
                self.inline = "src" not in fields and (fields.get("type") or "").strip().lower() in (
                    "", "module", "text/javascript", "application/javascript")
            if not check_form or tag not in ("form", "input"):
                return
            fields = {k: (v or "").strip() for k, v in attrs}
            if tag == "form":
                self.email = self.password = False
                self.active = (fields.get("method", "").lower() == "post" and
                               bool(re.match(r"https?://[^/\s?#]+", fields.get("action", ""), re.I)))
            elif self.active:
                kind = fields.get("type", "text").lower()
                if kind == "password":
                    self.password = True
                if kind in ("text", "email") and re.fullmatch(
                        r"[^@\s]{1,64}@[^@\s]{1,253}\.[^@\s]{1,63}", fields.get("value", "")):
                    self.email = True

        def handle_data(self, text):
            # HTMLParser supplies an entire inline block when its closing tag arrives.
            if self.inline and not self.encoded:
                self.encoded = _encoded_script(text)

        def handle_endtag(self, tag):
            if tag == "script":
                self.inline = False
            if tag == "form" and self.active:
                self.found |= self.email and self.password
                self.active = False

    parser = Page()
    try:
        parser.feed(data.decode("latin-1"))
        parser.close()
    except (AssertionError, ValueError):
        # Malformed declarations must not discard results from the engines.
        return []
    signals = []
    if parser.found:
        signals.append("prefilled_email_password_post_absolute_url")
    if parser.encoded:
        signals.append("encoded_inline_script_eval")
    return signals
