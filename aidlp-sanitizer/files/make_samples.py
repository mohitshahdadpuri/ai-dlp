"""Generate the sample PDFs / image used to exercise the scanner.

Produces:
  sample-invoice.pdf   text-layer PDF  -> exercises extract_pdf_text + Finance classification
  sample-scanned.pdf   image-only PDF  -> exercises the pdftoppm + OCR path
  sample-payslip.png   image           -> exercises the standalone-image OCR path
"""
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from PIL import Image, ImageDraw, ImageFont

W, H = A4

INVOICE_LINES = [
    ("Helvetica-Bold", 14, "TAX INVOICE"),
    ("Helvetica", 9, "Northwind Components Pvt Ltd  |  Invoice No. INV-2026-00184"),
    ("Helvetica", 9, "Invoice date: 12 August 2026     Payment terms: Net 30"),
    ("Helvetica", 9, ""),
    ("Helvetica-Bold", 10, "Bill to"),
    ("Helvetica", 9, "Rahul Sharma"),
    ("Helvetica", 9, "Email: rahul.sharma@example.com"),
    ("Helvetica", 9, "Mobile: +91-9876543210"),
    ("Helvetica", 9, "PAN: ABCPK1234X      GSTIN: 27ABCPK1234X1ZP"),
    ("Helvetica", 9, ""),
    ("Helvetica-Bold", 10, "Line items"),
    ("Helvetica", 9, "Purchase order PO-4471   Consulting services   180,000.00"),
    ("Helvetica", 9, "Purchase order PO-4472   Support retainer       45,000.00"),
    ("Helvetica", 9, "Taxable value                                  225,000.00"),
    ("Helvetica", 9, "GST @ 18%                                       40,500.00"),
    ("Helvetica", 9, "TDS deducted at source                          -4,500.00"),
    ("Helvetica-Bold", 10, "Net payable                                    261,000.00"),
    ("Helvetica", 9, ""),
    ("Helvetica-Bold", 10, "Bank details"),
    ("Helvetica", 9, "Account name: Northwind Components Pvt Ltd"),
    ("Helvetica", 9, "IFSC: HDFC0001234      IBAN: DE89370400440532013000"),
    ("Helvetica", 9, "Remittance advice to accounts@example.com"),
    ("Helvetica", 9, ""),
    ("Helvetica", 8, "A credit note will be issued against any short payment."),
    ("Helvetica", 8, "This is a computer generated tax invoice. Test data only."),
]


def make_invoice_pdf(path="sample-invoice.pdf"):
    c = canvas.Canvas(path, pagesize=A4)
    y = H - 60
    for font, size, line in INVOICE_LINES:
        c.setFont(font, size)
        c.drawString(56, y, line)
        y -= size + 6
    c.save()
    print("wrote", path)


SCANNED_LINES = [
    "DELIVERY CHALLAN  -  SCANNED COPY",
    "",
    "Consignee : Rahul Sharma",
    "PAN       : ABCPK1234X",
    "Aadhaar   : 4321 8765 2109",
    "Mobile    : 98123 45678",
    "Vehicle   : MH 12 AB 1234",
    "",
    "Received in good condition.",
]


def _render_text_image(lines, size=(1240, 700), font_size=30):
    img = Image.new("RGB", size, "white")
    d = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype(
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", font_size)
    except OSError:
        font = ImageFont.load_default()
    y = 50
    for line in lines:
        d.text((60, y), line, fill="black", font=font)
        y += font_size + 16
    return img


def make_scanned_pdf(path="sample-scanned.pdf"):
    # Image-only PDF: no text layer at all, so extract_pdf_text finds < 50
    # meaningful characters and the scanner switches to the OCR path.
    img = _render_text_image(SCANNED_LINES)
    img.save(path, "PDF", resolution=150.0)
    print("wrote", path)


PAYSLIP_LINES = [
    "PAYSLIP - AUGUST 2026",
    "",
    "Employee : Rahul Sharma",
    "PAN      : ABCPK1234X",
    "Email    : rahul.sharma@example.com",
    "Net pay  : 148,220.00",
]


def make_payslip_png(path="sample-payslip.png"):
    img = _render_text_image(PAYSLIP_LINES, size=(1100, 460))
    img.save(path)
    print("wrote", path)


if __name__ == "__main__":
    make_invoice_pdf()
    make_scanned_pdf()
    make_payslip_png()
