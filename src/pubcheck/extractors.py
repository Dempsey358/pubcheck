"""Turn files into scannable pieces: text, metadata, and nested members.

Every extractor yields tuples:
    ("text",  location, text)
    ("meta",  rule_id, location, value)
    ("child", member_name, data)
    ("skip",  reason)
No XML parser is used (regex only), so hostile XML cannot trigger XXE or
entity-expansion attacks.
"""
from __future__ import annotations

import gzip
import io
import re
import struct
import tarfile
import zipfile
from typing import Iterator

from .detectors import Rule

META_RULES = {
    r.id: r
    for r in [
        Rule("meta-gps", "metadata", "high", "GPS location in image metadata", "画像に位置情報（GPS）"),
        Rule("meta-author", "metadata", "medium", "Author name in document metadata", "文書の作成者名"),
        Rule("meta-last-modified-by", "metadata", "medium", "'Last modified by' name in metadata", "最終更新者名"),
        Rule("meta-company", "metadata", "medium", "Company / manager in metadata", "会社名・管理者名"),
        Rule("meta-comment-author", "metadata", "medium", "Comment or tracked-change author", "コメント・変更履歴の作成者名"),
        Rule("meta-comment", "metadata", "low", "Comment text / description in metadata", "メタデータ内のコメント・説明"),
        Rule("meta-software", "metadata", "low", "Software / device that created the file", "作成ソフト・機種名"),
        Rule("meta-serial", "metadata", "low", "Device serial number", "機器のシリアル番号"),
        Rule("encrypted", "metadata", "low", "Encrypted content could not be inspected", "暗号化されていて中身を確認できない"),
    ]
}

LIMITS = {"depth": 5, "total_bytes": 500 * 1024 * 1024, "members": 10000, "member_bytes": 200 * 1024 * 1024}

TEXT_EXT = {
    ".txt", ".md", ".csv", ".tsv", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env",
    ".xml", ".html", ".htm", ".js", ".ts", ".py", ".rb", ".go", ".java", ".cs", ".php", ".sh", ".ps1",
    ".bat", ".sql", ".log", ".properties", ".tf", ".vbs", ".rs", ".kt", ".swift", ".c", ".h", ".cpp",
}


# ------------------------------------------------------------------ helpers

def decode_text(data: bytes) -> str | None:
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    if b"\x00" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        return data.decode("cp932")
    except UnicodeDecodeError:
        return data.decode("utf-8", "replace")


_ENTITY = {"&lt;": "<", "&gt;": ">", "&amp;": "&", "&quot;": '"', "&apos;": "'"}
_ENT_RE = re.compile(r"&(?:lt|gt|amp|quot|apos);|&#(x[0-9A-Fa-f]+|\d+);")


def unescape(s: str) -> str:
    def rep(m):
        g = m.group(0)
        if g in _ENTITY:
            return _ENTITY[g]
        num = m.group(1)
        try:
            return chr(int(num[1:], 16) if num[0] == "x" else int(num))
        except (ValueError, OverflowError):
            return ""
    return _ENT_RE.sub(rep, s)


_BREAK_RE = re.compile(r"</(?:w:p|a:p|si|c|row|text:p|text:h|table:table-cell)>|<w:br/?>|<w:tab/>|<text:line-break/>")
_TAG_RE = re.compile(r"<[^>]{0,4000}>")


def xml_text(xml: str) -> str:
    return unescape(_TAG_RE.sub("", _BREAK_RE.sub("\n", xml)))


def _tag_values(xml: str, tag: str) -> list[str]:
    return [unescape(v).strip() for v in re.findall(r"<%s(?:\s[^>]*)?>([^<]{1,500})</%s>" % (tag, tag), xml)]


def _attr_values(xml: str, attr: str) -> list[str]:
    return [unescape(v).strip() for v in re.findall(r"\b%s=\"([^\"]{1,300})\"" % attr, xml)]


def sniff(name: str, data: bytes) -> str:
    low = name.lower()
    head = data[:16]
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return "zip"
    if head.startswith(b"%PDF"):
        return "pdf"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if head[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    if data[4:8] == b"ftyp" and data[8:12] in (b"heic", b"heix", b"mif1", b"msf1", b"heim", b"heis", b"avif"):
        return "heic"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    if low.endswith((".gif", ".bmp", ".ico", ".mp3", ".mp4", ".mov", ".avi", ".wav", ".exe", ".dll",
                     ".so", ".dylib", ".class", ".pyc", ".woff", ".woff2", ".ttf", ".otf", ".7z", ".rar")):
        return "binary"
    return "text"


# ------------------------------------------------------------------ archives

def extract_zip(name: str, data: bytes, budget: dict) -> Iterator[tuple]:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, OSError) as e:
        yield ("skip", f"broken zip: {e}")
        return
    names = zf.namelist()
    if "[Content_Types].xml" in names or "mimetype" in names:
        yield from _extract_office(zf, budget)
        return
    for info in zf.infolist():
        if info.is_dir():
            continue
        if info.flag_bits & 0x1:
            yield ("meta", "encrypted", info.filename, info.filename)
            continue
        member = _read_member(zf, info, budget)
        if isinstance(member, str):
            yield ("skip", f"{info.filename}: {member}")
            if member.startswith("limit"):
                return
            continue
        yield ("child", info.filename, member)


def _read_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, budget: dict):
    budget["members"] += 1
    if budget["members"] > LIMITS["members"]:
        return "limit: too many archive members"
    if info.file_size > LIMITS["member_bytes"]:
        return "member too large"
    if info.compress_size and info.file_size / max(info.compress_size, 1) > 1000 and info.file_size > 10_000_000:
        return "suspicious compression ratio (zip bomb?)"
    if budget["bytes"] + info.file_size > LIMITS["total_bytes"]:
        return "limit: total uncompressed size"
    try:
        with zf.open(info) as f:
            out = f.read(LIMITS["member_bytes"] + 1)
    except (RuntimeError, NotImplementedError, zipfile.BadZipFile, OSError, EOFError) as e:
        return f"cannot read ({e})"
    if len(out) > LIMITS["member_bytes"]:
        return "member too large"
    budget["bytes"] += len(out)
    return out


def extract_tar(name: str, data: bytes, budget: dict) -> Iterator[tuple]:
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except (tarfile.TarError, OSError, EOFError) as e:
        yield ("skip", f"broken tar: {e}")
        return
    with tf:
        for m in tf:
            if not m.isfile():
                continue
            budget["members"] += 1
            if budget["members"] > LIMITS["members"] or budget["bytes"] + m.size > LIMITS["total_bytes"]:
                yield ("skip", "limit: archive too large")
                return
            if m.size > LIMITS["member_bytes"]:
                yield ("skip", f"{m.name}: member too large")
                continue
            f = tf.extractfile(m)
            if f is None:
                continue
            content = f.read()
            budget["bytes"] += len(content)
            yield ("child", m.name, content)


def extract_gzip(name: str, data: bytes, budget: dict) -> Iterator[tuple]:
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
            out = g.read(LIMITS["member_bytes"] + 1)
    except (OSError, EOFError) as e:
        yield ("skip", f"broken gzip: {e}")
        return
    if len(out) > LIMITS["member_bytes"]:
        yield ("skip", "decompressed size too large")
        return
    budget["bytes"] += len(out)
    inner = name[:-3] if name.lower().endswith(".gz") else name + ".out"
    if name.lower().endswith(".tgz"):
        inner = name[:-4] + ".tar"
    yield ("child", inner.rsplit("/", 1)[-1], out)


# ------------------------------------------------------------------ Office / ODF

_SKIP_PARTS = re.compile(
    r"(?i)(?:styles|stylesWithEffects|theme\d*|fontTable|settings|webSettings|numbering|"
    r"presProps|viewProps|tableStyles|calcChain|\[Content_Types\]|manifest|\.rels)(?:\.xml)?$"
)
_MEDIA = re.compile(r"(?i)(?:^|/)(?:media|embeddings|Pictures|Object[^/]*)/[^/]+$")


def _extract_office(zf: zipfile.ZipFile, budget: dict) -> Iterator[tuple]:
    for info in zf.infolist():
        n = info.filename
        if info.is_dir():
            continue
        if _MEDIA.search(n):
            member = _read_member(zf, info, budget)
            if isinstance(member, bytes):
                yield ("child", n, member)
            continue
        if not n.lower().endswith((".xml", ".rdf")) or _SKIP_PARTS.search(n.rsplit("/", 1)[-1]):
            continue
        member = _read_member(zf, info, budget)
        if not isinstance(member, bytes):
            continue
        xml = member.decode("utf-8", "replace")
        low = n.lower()
        if low in ("docprops/core.xml", "meta.xml"):
            for v in _tag_values(xml, "dc:creator") + _tag_values(xml, "meta:initial-creator"):
                if v:
                    yield ("meta", "meta-author", n, v)
            for v in _tag_values(xml, "cp:lastModifiedBy"):
                if v:
                    yield ("meta", "meta-last-modified-by", n, v)
            for tag in ("dc:description", "dc:subject", "cp:keywords", "dc:title"):
                for v in _tag_values(xml, tag):
                    if v:
                        yield ("text", f"{n} ({tag})", v)
            for v in _tag_values(xml, "meta:generator"):
                yield ("meta", "meta-software", n, v)
            continue
        if low == "docprops/app.xml":
            for tag in ("Company", "Manager"):
                for v in _tag_values(xml, tag):
                    if v:
                        yield ("meta", "meta-company", n, v)
            continue
        if low == "docprops/custom.xml":
            yield ("text", n, xml_text(xml))
            continue
        # comment / revision authors
        authors = set(_attr_values(xml, "w:author"))
        if "comment" in low or "person" in low or "authors" in low:
            authors |= set(_tag_values(xml, "author")) | set(_attr_values(xml, "name"))
            authors |= set(_attr_values(xml, "displayName")) | set(_attr_values(xml, "userId"))
        authors |= set(_tag_values(xml, "dc:creator")) if "content.xml" in low else set()
        for a in sorted(x for x in authors if x):
            yield ("meta", "meta-comment-author", n, a)
        yield ("text", n, xml_text(xml))


# ------------------------------------------------------------------ PDF

def extract_pdf(name: str, data: bytes) -> Iterator[tuple]:
    try:
        import pypdf  # type: ignore
    except ImportError:
        pypdf = None
    if pypdf is not None:
        try:
            reader = pypdf.PdfReader(io.BytesIO(data))
            if reader.is_encrypted:
                try:
                    if not reader.decrypt(""):
                        raise ValueError
                except Exception:
                    yield ("meta", "encrypted", "PDF", "password-protected PDF")
                    return
            info = reader.metadata or {}
            for key, rid in (("/Author", "meta-author"), ("/Creator", "meta-software"), ("/Producer", "meta-software")):
                v = info.get(key)
                if v:
                    yield ("meta", rid, f"PDF {key}", str(v))
            for key in ("/Title", "/Subject", "/Keywords"):
                v = info.get(key)
                if v:
                    yield ("text", f"PDF {key}", str(v))
            yield from _pdf_xmp(data)
            for i, page in enumerate(reader.pages, 1):
                try:
                    text = page.extract_text() or ""
                except Exception as e:  # malformed content streams
                    yield ("skip", f"page {i}: {e}")
                    text = ""
                if text:
                    yield ("text", f"page {i}", text)
                for annot in page.get("/Annots") or []:
                    try:
                        a = annot.get_object()
                    except Exception:
                        continue
                    if a.get("/T"):
                        yield ("meta", "meta-comment-author", f"page {i} annotation", str(a["/T"]))
                    if a.get("/Contents"):
                        yield ("text", f"page {i} annotation", str(a["/Contents"]))
            return
        except Exception as e:
            yield ("skip", f"pypdf could not parse ({e.__class__.__name__}); using raw fallback")
    # Fallback without pypdf: metadata only (uncompressed objects + XMP).
    raw = data.decode("latin-1")
    for m in re.finditer(r"/Author\s*\(((?:\\.|[^\\)]){1,300})\)", raw):
        yield ("meta", "meta-author", "PDF /Author", _pdf_string(m.group(1)))
    yield from _pdf_xmp(data)
    if pypdf is None:
        yield ("skip", "PDF text not scanned (install the 'pdf' extra: pip install pubcheck[pdf])")


def _pdf_string(s: str) -> str:
    b = re.sub(r"\\([()\\])", r"\1", s).encode("latin-1", "replace")
    if b.startswith(b"\xfe\xff"):
        return b[2:].decode("utf-16-be", "replace")
    return b.decode("latin-1")


def _pdf_xmp(data: bytes) -> Iterator[tuple]:
    i = data.find(b"<x:xmpmeta")
    if i < 0:
        return
    j = data.find(b"</x:xmpmeta>", i)
    xmp = data[i:j if j > 0 else i + 200000].decode("utf-8", "replace")
    yield from _xmp_fields(xmp, "XMP")


def _xmp_fields(xmp: str, loc: str) -> Iterator[tuple]:
    block = re.search(r"<dc:creator>(.*?)</dc:creator>", xmp, re.S)
    if block:
        for v in re.findall(r"<rdf:li[^>]*>([^<]+)</rdf:li>", block.group(1)):
            yield ("meta", "meta-author", f"{loc} dc:creator", unescape(v).strip())
    for v in _attr_values(xmp, "dc:creator"):
        yield ("meta", "meta-author", f"{loc} dc:creator", v)
    for tag in ("photoshop:AuthorsPosition", "xmpRights:Owner", "Iptc4xmpCore:CreatorContactInfo"):
        for v in _tag_values(xmp, tag):
            yield ("meta", "meta-author", f"{loc} {tag}", v)
    for v in _tag_values(xmp, "exif:GPSLatitude") + _attr_values(xmp, "exif:GPSLatitude"):
        yield ("meta", "meta-gps", f"{loc} GPS", v)


# ------------------------------------------------------------------ images / EXIF

_TIFF_TYPES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}


def parse_tiff(buf: bytes) -> dict:
    """Minimal TIFF/EXIF reader. Returns {tag: value} merged over IFD0, EXIF and GPS IFDs."""
    if len(buf) < 8 or buf[:2] not in (b"II", b"MM"):
        return {}
    e = "<" if buf[:2] == b"II" else ">"
    out: dict = {}

    def read_ifd(off: int, prefix: str, depth: int = 0):
        if depth > 3 or off <= 0 or off + 2 > len(buf):
            return
        (count,) = struct.unpack_from(e + "H", buf, off)
        for k in range(min(count, 512)):
            p = off + 2 + 12 * k
            if p + 12 > len(buf):
                return
            tag, typ, n = struct.unpack_from(e + "HHI", buf, p)
            size = _TIFF_TYPES.get(typ, 1) * n
            if size > 1_000_000:
                continue
            vo = p + 8 if size <= 4 else struct.unpack_from(e + "I", buf, p + 8)[0]
            raw = buf[vo:vo + size]
            if len(raw) < size:
                continue
            if typ == 3:
                val = struct.unpack_from(e + "%dH" % n, raw)
            elif typ in (4, 9):
                val = struct.unpack_from(e + "%dI" % n, raw)
            elif typ in (5, 10):
                v = struct.unpack_from(e + "%dI" % (2 * n), raw)
                val = tuple(v[i] / v[i + 1] if v[i + 1] else 0 for i in range(0, len(v), 2))
            else:
                val = raw
            if tag == 0x8769 and prefix == "":
                read_ifd(val[0], "", depth + 1)
            elif tag == 0x8825 and prefix == "":
                read_ifd(val[0], "gps:", depth + 1)
            else:
                out[prefix + str(tag)] = val

    try:
        read_ifd(struct.unpack_from(e + "I", buf, 4)[0], "")
    except struct.error:
        pass
    return out


def _ascii(v) -> str:
    if isinstance(v, bytes):
        if v.startswith((b"ASCII\x00\x00\x00", b"UNICODE\x00", b"JIS\x00\x00\x00\x00\x00")):
            body = v[8:]
            return (body.decode("utf-16", "replace") if v.startswith(b"UNICODE") else body.decode("utf-8", "replace")).strip("\x00 ")
        try:
            return v.decode("utf-8").strip("\x00 ")
        except UnicodeDecodeError:
            return v.decode("latin-1").strip("\x00 ")
    return str(v)


def exif_items(tiff: dict, loc: str = "EXIF") -> Iterator[tuple]:
    lat, lon = tiff.get("gps:2"), tiff.get("gps:4")
    if lat and lon and any(lat) and any(lon):
        def deg(t):
            t = list(t) + [0, 0, 0]
            return t[0] + t[1] / 60 + t[2] / 3600
        la = deg(lat) * (-1 if _ascii(tiff.get("gps:1", b"N")).startswith("S") else 1)
        lo = deg(lon) * (-1 if _ascii(tiff.get("gps:3", b"E")).startswith("W") else 1)
        yield ("meta", "meta-gps", f"{loc} GPS", f"{la:.6f},{lo:.6f}")
    for tag, rid in (("315", "meta-author"), ("33432", "meta-author"), ("42032", "meta-author")):
        if tag in tiff and _ascii(tiff[tag]):
            yield ("meta", rid, loc, _ascii(tiff[tag]))
    if "40093" in tiff:  # XPAuthor (UTF-16LE)
        v = bytes(tiff["40093"]).decode("utf-16-le", "replace").strip("\x00 ")
        if v:
            yield ("meta", "meta-author", loc, v)
    for tag in ("270", "37510", "40092"):  # ImageDescription, UserComment, XPComment
        if tag in tiff:
            v = bytes(tiff[tag]).decode("utf-16-le", "replace") if tag == "40092" else _ascii(tiff[tag])
            v = v.strip("\x00 ")
            if v:
                yield ("meta", "meta-comment", loc, v)
                yield ("text", f"{loc} comment", v)
    for tag in ("42033", "42037"):  # BodySerialNumber, LensSerialNumber
        if tag in tiff and _ascii(tiff[tag]):
            yield ("meta", "meta-serial", loc, _ascii(tiff[tag]))
    parts = [_ascii(tiff[t]) for t in ("271", "272") if t in tiff]
    if parts:
        yield ("meta", "meta-software", loc, " ".join(p for p in parts if p))


def extract_image(kind: str, data: bytes) -> Iterator[tuple]:
    if kind == "tiff":
        yield from exif_items(parse_tiff(data))
        return
    if kind == "jpeg":
        i = 2
        while i + 4 <= len(data) and data[i] == 0xFF:
            marker = data[i + 1]
            if marker in (0xD9, 0xDA):
                break
            (ln,) = struct.unpack_from(">H", data, i + 2)
            seg = data[i + 4:i + 2 + ln]
            if marker == 0xE1 and seg.startswith(b"Exif\x00\x00"):
                yield from exif_items(parse_tiff(seg[6:]))
            elif marker == 0xE1 and b"x:xmpmeta" in seg:
                yield from _xmp_fields(seg.decode("utf-8", "replace"), "XMP")
            elif marker == 0xFE:
                txt = seg.decode("utf-8", "replace").strip("\x00 ")
                if txt:
                    yield ("text", "JPEG comment", txt)
            i += 2 + ln
        return
    if kind == "png":
        i = 8
        while i + 8 <= len(data):
            ln, typ = struct.unpack_from(">I4s", data, i)
            body = data[i + 8:i + 8 + ln]
            if typ == b"eXIf":
                yield from exif_items(parse_tiff(body))
            elif typ in (b"tEXt", b"iTXt", b"zTXt"):
                key, _, rest = body.partition(b"\x00")
                k = key.decode("latin-1")
                if typ == b"zTXt":
                    import zlib
                    try:
                        val = zlib.decompress(rest[1:], bufsize=65536).decode("latin-1")
                    except zlib.error:
                        val = ""
                elif typ == b"iTXt":
                    comp = rest[:1] == b"\x01"
                    parts = rest[2:].split(b"\x00", 2)
                    txt = parts[2] if len(parts) == 3 else b""
                    if comp:
                        import zlib
                        try:
                            txt = zlib.decompress(txt)
                        except zlib.error:
                            txt = b""
                    val = txt.decode("utf-8", "replace")
                else:
                    val = rest.decode("latin-1")
                if k == "XML:com.adobe.xmp":
                    yield from _xmp_fields(val, "XMP")
                elif k.lower() in ("author", "artist", "copyright"):
                    yield ("meta", "meta-author", f"PNG {k}", val.strip())
                elif val.strip():
                    yield ("text", f"PNG {k}", val)
            if typ == b"IEND":
                break
            i += 12 + ln
        return
    if kind == "webp":
        i = 12
        while i + 8 <= len(data):
            typ, ln = struct.unpack_from("<4sI", data, i)
            body = data[i + 8:i + 8 + ln]
            if typ == b"EXIF":
                yield from exif_items(parse_tiff(body[6:] if body.startswith(b"Exif\x00\x00") else body))
            elif typ == b"XMP ":
                yield from _xmp_fields(body.decode("utf-8", "replace"), "XMP")
            i += 8 + ln + (ln & 1)
        return
    if kind == "heic":
        try:
            from PIL import Image  # type: ignore
            import pillow_heif  # type: ignore
            pillow_heif.register_heif_opener()
            img = Image.open(io.BytesIO(data))
            raw = img.info.get("exif")
            if raw:
                yield from exif_items(parse_tiff(raw[6:] if raw.startswith(b"Exif\x00\x00") else raw))
            xmp = img.info.get("xmp")
            if xmp:
                yield from _xmp_fields(xmp.decode("utf-8", "replace") if isinstance(xmp, bytes) else str(xmp), "XMP")
        except ImportError:
            yield ("skip", "HEIC metadata not scanned (install the 'heic' extra: pip install pubcheck[heic])")
        except Exception as e:
            yield ("skip", f"HEIC could not be read ({e.__class__.__name__})")


# ------------------------------------------------------------------ legacy OLE (.doc/.xls/.ppt)

def extract_ole(name: str, data: bytes) -> Iterator[tuple]:
    try:
        import olefile  # type: ignore
    except ImportError:
        # Without olefile: pull printable UTF-16LE runs, which covers most body text.
        text = "\n".join(m.decode("utf-16-le", "replace") for m in re.findall(rb"(?:[\x20-\x7e\x00-\xff][\x00\x30\x4e-\x9f\xff]){4,}", data[:20_000_000]))
        yield ("text", "OLE strings", text)
        yield ("skip", "legacy Office metadata not scanned (install the 'office' extra: pip install pubcheck[office])")
        return
    try:
        ole = olefile.OleFileIO(io.BytesIO(data))
        meta = ole.get_metadata()
        for attr, rid in (("author", "meta-author"), ("last_saved_by", "meta-last-modified-by"),
                          ("company", "meta-company"), ("manager", "meta-company")):
            v = getattr(meta, attr, None)
            if v:
                v = v.decode("cp932", "replace") if isinstance(v, bytes) else str(v)
                if v.strip():
                    yield ("meta", rid, "OLE properties", v.strip())
        ole.close()
    except Exception as e:
        yield ("skip", f"OLE metadata unreadable ({e.__class__.__name__})")
    text = "\n".join(m.decode("utf-16-le", "replace") for m in re.findall(rb"(?:[\x20-\x7e][\x00]|[\x00-\xff][\x30\x4e-\x9f]){4,}", data[:20_000_000]))
    yield ("text", "OLE strings", text)


def extract(name: str, data: bytes, budget: dict) -> Iterator[tuple]:
    kind = sniff(name, data)
    if kind == "zip":
        yield from extract_zip(name, data, budget)
    elif kind == "tar":
        yield from extract_tar(name, data, budget)
    elif kind == "gzip":
        if name.lower().endswith((".tar.gz", ".tgz")):
            yield from extract_tar(name, data, budget)
        else:
            yield from extract_gzip(name, data, budget)
    elif kind == "pdf":
        yield from extract_pdf(name, data)
    elif kind in ("jpeg", "png", "webp", "tiff", "heic"):
        yield from extract_image(kind, data)
    elif kind == "ole":
        yield from extract_ole(name, data)
    elif kind == "binary":
        return
    else:
        text = decode_text(data)
        if text is None:
            return
        yield ("text", "", text)
