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
    """Recognize selected headers without extracting or loading their contents."""
    if len(data) >= 52 and data.startswith(b"\x7fELF") and data[4] in (1, 2) and data[5] in (1, 2):
        order = "little" if data[5] == 1 else "big"
        offset, size = (40, 52) if data[4] == 1 else (52, 64)
        if (len(data) >= size and data[6] == 1 and int.from_bytes(data[20:24], order) == 1
                and int.from_bytes(data[offset:offset+2], order) == size):
            return "elf"
    # ShellLinkHeader size, LinkCLSID and all three reserved fields.
    if (len(data) >= 76 and data.startswith(bytes.fromhex("4c000000 01140200 0000 0000 c000 000000000046"))
            and data[66:76] == bytes(10)):
        return "lnk"
    if len(data) >= 20 and data.startswith(b"Rar!\x1a\x07\x00") and data[9] == 0x73:
        if 13 <= int.from_bytes(data[12:14], "little") <= len(data) - 7:
            return "rar"
    # RAR5 main header with a single-byte size field only.
    if (len(data) >= 16 and data.startswith(b"Rar!\x1a\x07\x01\x00")
            and 3 <= data[12] < 128 and data[13] == 1 and 13 + data[12] <= len(data)):
        return "rar"
    if len(data) >= 112 and re.match(rb"dex\n[0-9]{3}\x00", data):
        if struct.unpack_from("<3I", data, 32) == (len(data), 112, 0x12345678):
            return "dex"
    # Fixed header, at least two deflate bytes and trailer. No reserved flags.
    if len(data) >= 20 and data.startswith(b"\x1f\x8b\x08") and not data[3] & 0xe0:
        return "gzip"
    return zip_layout_hint(data)


def pdf_prominent_link(data: bytes) -> bool:
    """Review a large external click area followed by many small PDF links."""
    if len(data) > 1024**2 or not PDF_HEADER.match(data) or b"/Rect" not in data:
        return False
    from urllib.parse import urlsplit

    rects = re.finditer(rb"/Rect\s{0,16}\[([+\d.\s-]{7,120})\]", data)
    hosts = set()
    schemes = set()
    count = 0
    for count, rect in enumerate(rects, 1):
        if count > 128:
            return False
        # Don't join an unrelated rectangle to a link in the next annotation.
        tail = data[rect.end():rect.end() + 2304]
        link = re.search(rb"/URI\s{0,16}\((https?://[^()\s]{1,2048})\)", tail, re.I)
        if not link or link.start() > 256 or any(token in tail[:link.start()] for token in (b"/Rect", b"endobj", b">>")):
            return False
        try:
            x, y, u, v = map(float, rect[1].split())
            url = urlsplit(link[1].decode("ascii"))
            if not url.hostname:
                return False
        except ValueError:
            return False
        if count == 1:
            if abs(u-x) < 240 or abs(v-y) < 100 or not url.query or url.path.lower().endswith(".pdf"):
                return False
            target = url.hostname
        else:
            if not 0 < abs(v-y) <= 30 or not url.path.lower().endswith(".pdf") or url.query:
                return False
            hosts.add(url.hostname)
            schemes.add(url.scheme)
    return count >= 12 and len(hosts) >= 8 and len(schemes) == 2 and target not in hosts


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
