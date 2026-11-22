"""Build the files the end-to-end test cases (TEST-CASES.md) upload.

Standard library only. Writes into testing/fixtures/ (git-ignored).

    python testing/make-fixtures.py            # all fixtures except EICAR
    python testing/make-fixtures.py --eicar    # also write fixtures/eicar.txt

Every sensitive value below is a published test value or made up; none belongs
to a real person or account. EICAR is opt-in because Windows Defender
quarantines it the moment it is written, which can confuse a run that only
wanted the other files.
"""
import os
import struct
import sys
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "fixtures")

# One value per detector the shipped policies act on. Keep in step with
# TEST-CASES.md section 3, which quotes these.
VALUES = {
    "PAN": "ABCPE1234F",
    "EMAIL": "priya.sharma@example.com",
    "Mobile": "98765-43210",
    "Aadhar": "2345 6789 0123",
    "Visa": "4111 1111 1111 1111",
    "IBAN": "GB82WEST12345698765432",
    "IFSC": "HDFC0001234",
    "IPv4": "10.20.30.40",
}

SENSITIVE_LINES = [
    "Customer onboarding note (TEST DATA - not real)",
    f"Name: Priya Sharma   PAN: {VALUES['PAN']}",
    f"Email: {VALUES['EMAIL']}   Mobile: {VALUES['Mobile']}",
    f"Aadhaar: {VALUES['Aadhar']}",
    f"Card on file: {VALUES['Visa']}",
    f"IBAN: {VALUES['IBAN']}   IFSC: {VALUES['IFSC']}",
    f"Ticket raised from host {VALUES['IPv4']}",
]
CLEAN_LINES = [
    "Quarterly planning notes",
    "Ship the onboarding flow, then revisit the pricing page.",
    "Nothing in this file should be flagged.",
]

EICAR = ("X5O!P%@AP[4" + chr(92) +
         "PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")


def write(name, data):
    path = os.path.join(OUT, name)
    mode = "wb" if isinstance(data, bytes) else "w"
    kw = {} if isinstance(data, bytes) else {"encoding": "utf-8", "newline": "\n"}
    with open(path, mode, **kw) as f:
        f.write(data)
    print(f"  {name:28} {os.path.getsize(path):>10,} bytes")


def xml_escape(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def docx(lines):
    paras = "".join(
        f'<w:p><w:r><w:t xml:space="preserve">{xml_escape(l)}</w:t></w:r></w:p>' for l in lines)
    parts = {
        "[Content_Types].xml":
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            '</Types>',
        "_rels/.rels":
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            '</Relationships>',
        "word/document.xml":
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            f'<w:body>{paras}</w:body></w:document>',
    }
    return zip_bytes(parts)


def xlsx(rows):
    strings, cells_xml = [], []
    for r, row in enumerate(rows, start=1):
        cells = []
        for c, val in enumerate(row):
            strings.append(val)
            ref = f"{chr(65 + c)}{r}"
            cells.append(f'<c r="{ref}" t="s"><v>{len(strings) - 1}</v></c>')
        cells_xml.append(f'<row r="{r}">{"".join(cells)}</row>')
    sst = "".join(f"<si><t>{xml_escape(s)}</t></si>" for s in strings)
    parts = {
        "[Content_Types].xml":
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>'
            '</Types>',
        "_rels/.rels":
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
            '</Relationships>',
        "xl/workbook.xml":
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="Customers" sheetId="1" r:id="rId1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels":
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>'
            '</Relationships>',
        "xl/worksheets/sheet1.xml":
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f'<sheetData>{"".join(cells_xml)}</sheetData></worksheet>',
        "xl/sharedStrings.xml":
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            f'count="{len(strings)}" uniqueCount="{len(strings)}">{sst}</sst>',
    }
    return zip_bytes(parts)


def pdf(lines):
    """A one-page PDF with a real text layer (Helvetica, uncompressed)."""
    def esc(s):
        return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    text = "BT /F1 11 Tf 50 780 Td 15 TL " + " ".join(
        f"({esc(l)}) Tj T*" for l in lines) + " ET"
    stream = text.encode("latin-1")
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objs, start=1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref}\n%%EOF\n").encode()
    return bytes(out)


def png(width=64, height=64):
    """A small solid-colour PNG: an image the host cannot read text from."""
    raw = b"".join(b"\x00" + b"\x20\x60\xc0" * width for _ in range(height))

    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data +
                struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))
    return (b"\x89PNG\r\n\x1a\n" +
            chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) +
            chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def zip_bytes(parts):
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in parts.items():
            z.writestr(name, data)
    return buf.getvalue()


def main():
    os.makedirs(OUT, exist_ok=True)
    print(f"Writing fixtures to {OUT}")
    body = "\n".join(SENSITIVE_LINES) + "\n"
    write("clean-notes.txt", "\n".join(CLEAN_LINES) + "\n")
    write("customer-pii.txt", body)
    write("customer-pii.csv",
          "name,pan,email,mobile,card\n"
          f"Priya Sharma,{VALUES['PAN']},{VALUES['EMAIL']},{VALUES['Mobile']},{VALUES['Visa']}\n"
          "Rahul Verma,ZQXPW9876K,rahul.verma@example.org,91234-56789,5555 5555 5555 4444\n")
    write("customer-pii.json",
          '{\n  "customer": "Priya Sharma",\n'
          f'  "pan": "{VALUES["PAN"]}",\n  "email": "{VALUES["EMAIL"]}",\n'
          f'  "server": "{VALUES["IPv4"]}"\n}}\n')
    write("customer-pii.docx", docx(SENSITIVE_LINES))
    write("customer-pii.xlsx", xlsx([
        ["Name", "PAN", "Email", "Card"],
        ["Priya Sharma", VALUES["PAN"], VALUES["EMAIL"], VALUES["Visa"]],
    ]))
    write("customer-pii.pdf", pdf(SENSITIVE_LINES))
    write("mixed-archive.zip", zip_bytes({
        "notes/customer-pii.txt": body,
        "notes/clean-notes.txt": "\n".join(CLEAN_LINES) + "\n",
        "images/logo.png": png(),
    }))
    write("screenshot.png", png())
    # A legacy Word 97-2003 file is an OLE compound document; the magic number
    # is enough for the host to route it to its "legacy binary" refusal.
    write("legacy-report.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 504)
    # Harmless bytes under blocked extensions: the name alone must stop them.
    write("installer.exe", b"MZ" + b"\x00" * 126 + b"not a real program\n")
    write("cleanup.ps1", "Write-Host 'harmless test script'\n")
    write("app-script.js", "console.log('source files are allowed on purpose');\n")
    # Over the server's 20 MB multer cap and the extension's 10 MB server-scan
    # cap, but under the local host's 500 MB cap.
    big_line = ("Load test filler line, nothing sensitive here. " * 2 + "\n").encode()
    big = big_line * (25 * 1024 * 1024 // len(big_line) + 1)
    write("large-25mb.txt", big + f"Tail value: {VALUES['PAN']}\n".encode())
    if "--eicar" in sys.argv:
        write("eicar.txt", EICAR)
    print("Done.")


if __name__ == "__main__":
    main()
