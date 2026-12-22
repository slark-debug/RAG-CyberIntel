
import re
import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

import pymupdf # PyMuPDF

# Project directories
BASE_DIR = Path(__file__).resolve().parents[1]

INPUT_DIR = BASE_DIR / "data" / "uploaded_reports"
OUTPUT_DIR = BASE_DIR / "data" / "processed"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

def clean_text(text: str) -> str:
    """
    Clean extracted PDF text without removing
    important cybersecurity information.
    """

    text = text.replace("\x00", " ")

    # Normalize whitespace while preserving paragraphs.
    text = text.replace("\r\n", "\n")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)

    return text.strip()

def calculate_file_hash(file_path: Path) -> str:
    """Calculate SHA-256 of the original PDF."""

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(block)

    return sha256.hexdigest()

def extract_pdf(file_path: Path):
    """
    Extract text page by page and retain
    source information for future citations.
    """

    records = []

    document = pymupdf.open(file_path)

    try:
        file_hash = calculate_file_hash(file_path)

        for page_number, page in enumerate(document, start=1):

            raw_text = page.get_text("text")
            cleaned = clean_text(raw_text)

            if not cleaned:
                continue

            record = {
                "document_id": file_hash,
                "source_file": file_path.name,
                "page_number": page_number,
                "text": cleaned,
                "extracted_at": datetime.now(
                    timezone.utc
                ).isoformat()
            }

            records.append(record)

    finally:
        document.close()

    return records

def save_records(records, source_file: str):
    """Save extracted page records as JSON."""

    output_name = Path(source_file).stem + ".json"
    output_path = OUTPUT_DIR / output_name

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(
            records,
            file,
            indent=4,
            ensure_ascii=False
        )

    return output_path

def process_all_pdfs():
    """Process all PDFs in the upload directory."""

    pdf_files = list(INPUT_DIR.glob("*.pdf"))

    if not pdf_files:
        print("No PDF files found in uploaded_reports.")
        return

    for pdf_file in pdf_files:

        print(f"\nProcessing: {pdf_file.name}")

        try:
            records = extract_pdf(pdf_file)

            if not records:
                print(
                    "No selectable text found. "
                    "This PDF may require OCR."
                )
                continue

            output_path = save_records(
                records,
                pdf_file.name
            )

            print("Pages extracted:", len(records))
            print("Saved to:", output_path)

        except Exception as error:
            print("Processing failed:", error)

if __name__ == "__main__":
    process_all_pdfs()