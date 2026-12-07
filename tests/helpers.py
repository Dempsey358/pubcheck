"""Build fake secrets and test files at runtime so the repository itself stays clean."""
import io
import struct
import zipfile

# Pieces are joined at runtime so no complete fake secret appears in the source.
AWS_KEY = "AK" + "IA" + "Q3EGXZ7T2MBV4KPA"
GH_TOKEN = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z5A"
EMAIL = "taro.yamada" + "@" + "example-corp.jp"
PHONE = "03-" + "5555-" + "0123"
ADDRESS = "東京都" + "千代田区" + "丸の内9丁目9番9号"
PASSWORD_LINE = "pass" + "word = " + '"Sup3r-' + 'Secr3t-Value!"'
AUTHOR = "Hanako " + "Suzuki"


def make_docx(author=AUTHOR, body="hello") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        z.writestr("docProps/core.xml",
                   '<?xml version="1.0"?><cp:coreProperties xmlns:cp="x" xmlns:dc="y">'
                   f"<dc:creator>{author}</dc:creator><cp:lastModifiedBy>{author}</cp:lastModifiedBy>"
                   "</cp:coreProperties>")
        z.writestr("word/document.xml",
                   f'<?xml version="1.0"?><w:document xmlns:w="z"><w:body><w:p><w:r><w:t>{body}</w:t>'
                   "</w:r></w:p></w:body></w:document>")
    return buf.getvalue()


def make_zip(members: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


def _rational(n, d=1):
    return struct.pack("<II", n, d)


def make_jpeg_with_gps() -> bytes:
    """Minimal JPEG whose EXIF has a GPS IFD (35.68N, 139.76E)."""
    # TIFF header (little endian), IFD0 at offset 8
    entries0 = 1
    ifd0_off = 8
    ifd0_size = 2 + entries0 * 12 + 4
    gps_off = ifd0_off + ifd0_size
    gps_entries = 4
    gps_size = 2 + gps_entries * 12 + 4
    data_off = gps_off + gps_size
    lat = _rational(35) + _rational(40) + _rational(48)
    lon = _rational(139) + _rational(45) + _rational(36)
    t = b"II*\x00" + struct.pack("<I", ifd0_off)
    t += struct.pack("<H", entries0) + struct.pack("<HHII", 0x8825, 4, 1, gps_off) + struct.pack("<I", 0)
    t += struct.pack("<H", gps_entries)
    t += struct.pack("<HHI", 1, 2, 2) + b"N\x00\x00\x00"
    t += struct.pack("<HHII", 2, 5, 3, data_off)
    t += struct.pack("<HHI", 3, 2, 2) + b"E\x00\x00\x00"
    t += struct.pack("<HHII", 4, 5, 3, data_off + 24)
    t += struct.pack("<I", 0)
    t += lat + lon
    app1 = b"Exif\x00\x00" + t
    seg = b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1
    return b"\xff\xd8" + seg + b"\xff\xd9"


def make_pdf(author=AUTHOR, text="hello") -> bytes:
    content = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin-1", "replace")
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
        b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n" + content + b"\nendstream",
        b"<< /Author (" + author.encode("latin-1") + b") /Producer (TestWriter 1.0) >>",
    ]
    out = b"%PDF-1.4\n"
    offsets = []
    for i, o in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + o + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return out
