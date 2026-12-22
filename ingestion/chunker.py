
import json
import re
import hashlib
from pathlib import Path

import tiktoken

INPUT_DIR = Path("data/processed")
OUTPUT_FILE = Path("data/processed/chunks.json")

CHUNK_SIZE = 450
CHUNK_OVERLAP = 75
MIN_CHUNK_SIZE = 30

# Lightweight tokenizer for approximate token counting.
ENCODING = tiktoken.get_encoding("cl100k_base")


def clean_text(text):
    """Clean extracted PDF text without removing useful content."""
    text = text.replace("\x00", " ")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def create_chunks(text):
    """Split text into overlapping token-based chunks."""
    tokens = ENCODING.encode(text)

    chunks = []
    start = 0

    while start < len(tokens):
        end = min(start + CHUNK_SIZE, len(tokens))
        chunk_tokens = tokens[start:end]
        chunk_text = ENCODING.decode(chunk_tokens).strip()

        if len(chunk_tokens) >= MIN_CHUNK_SIZE and chunk_text:
            chunks.append(chunk_text)

        if end == len(tokens):
            break

        start = end - CHUNK_OVERLAP

    return chunks




def load_pages():
    """Read JSON arrays, JSONL records, or concatenated JSON objects."""

    if not INPUT_DIR.exists():
        raise FileNotFoundError(
            f"Processed directory not found: {INPUT_DIR}"
        )

    json_files = sorted(INPUT_DIR.glob("research_paper_*.json"))

    if not json_files:
        raise FileNotFoundError(
            "No research_paper JSON files found in data/processed/"
        )

    pages = []
    decoder = json.JSONDecoder()

    for json_file in json_files:
        content = json_file.read_text(encoding="utf-8").strip()

        if not content:
            print("Skipping empty file:", json_file.name)
            continue

        position = 0
        file_records = []

        while position < len(content):
            while position < len(content) and content[position].isspace():
                position += 1

            if position >= len(content):
                break

            try:
                record, position = decoder.raw_decode(content, position)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON in {json_file.name}: {error}"
                ) from error

            if isinstance(record, list):
                file_records.extend(record)
            elif isinstance(record, dict) and isinstance(record.get("pages"), list):
                file_records.extend(record["pages"])
            elif isinstance(record, dict) and "text" in record:
                file_records.append(record)
            else:
                print("Skipping unsupported record in:", json_file.name)

        for record in file_records:
            record.setdefault("filename", json_file.name)
            pages.append(record)

        print(f"Loaded {len(file_records)} records from {json_file.name}")

    if not pages:
        raise ValueError("No usable page records were found.")

    return pages




def main():
    pages = load_pages()
    all_chunks = []

    for page in pages:
        text = clean_text(page.get("text", ""))

        if not text:
            continue

        page_chunks = create_chunks(text)

        for index, chunk_text in enumerate(page_chunks):
            chunk_id = hashlib.sha256(
                (
                    str(page.get("doc_id", page.get("filename", "")))
                    + str(page.get("page_number", 0))
                    + str(index)
                    + chunk_text
                ).encode("utf-8")
            ).hexdigest()

            record = {
                "chunk_id": chunk_id,
                "doc_id": page.get("doc_id"),
                "filename": page.get("filename"),
                "page_number": page.get("page_number"),
                "chunk_index": index,
                "text": chunk_text,
                "token_count": len(ENCODING.encode(chunk_text)),
                "total_pages": page.get("total_pages")
            }

            all_chunks.append(record)

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        for chunk in all_chunks:
            file.write(json.dumps(chunk, ensure_ascii=False) + "\n")

    print("\n========== MODULE 2 RESULTS ==========")
    print("Pages processed:", len(pages))
    print("Chunks generated:", len(all_chunks))
    print("Chunk size:", CHUNK_SIZE)
    print("Chunk overlap:", CHUNK_OVERLAP)
    print("Output file:", OUTPUT_FILE)

    if all_chunks:
        print("\nFirst chunk:")
        print("Filename:", all_chunks[0]["filename"])
        print("Page:", all_chunks[0]["page_number"])
        print("Tokens:", all_chunks[0]["token_count"])
        print("Text:", all_chunks[0]["text"][:500])

    print("\nModule 2 completed.")


if __name__ == "__main__":
    main()
