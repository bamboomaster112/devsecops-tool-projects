"""Invoice service: renders an invoice PDF and a plain-text copy for e-mail."""
import fitz  # PyMuPDF
import html2text
from flask import Flask, Response

app = Flask(__name__)


@app.get("/invoices/<int:number>.pdf")
def invoice_pdf(number: int):
    doc = fitz.open()
    page = doc.new_page()
    page.insert_text((72, 72), f"Invoice {number}")
    return Response(doc.tobytes(), mimetype="application/pdf")


@app.get("/invoices/<int:number>.txt")
def invoice_text(number: int):
    return html2text.html2text(f"<h1>Invoice {number}</h1><p>Thank you for your order.</p>")
