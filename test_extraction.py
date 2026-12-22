
import json
from pathlib import Path

OUTPUT_DIR = Path("data/processed")


def read_json_records(file_path):
    """Read JSON arrays, individual objects, or multiple JSON objects."""

    content = file_path.read_text(encoding="utf-8").strip()

    if not content:
        return []

    decoder = json.JSONDecoder()
    records = []
    position = 0

    while position < len(content):
        # Skip whitespace and newlines
        while position < len(content) and content[position].isspace():
            position += 1

        if position >= len(content):
            break

        record, position = decoder.raw_decode(content, position)

        if isinstance(record, list):
            records.extend(record)
        else:
            records.append(record)

    return records


def main():
    json_files = list(OUTPUT_DIR.glob("research_paper_*.json"))

    if not json_files:
        print("No research paper JSON files found.")
        return

    for json_file in json_files:
        records = read_json_records(json_file)

        print("\n" + "=" * 60)
        print("PDF filename:", json_file.name)
        print("Number of extracted pages:", len(records))

        if records:
            first_page = records[0]

            print("First page number:",
                  first_page.get("page_number", "N/A"))

            print("\nFirst 300 characters:")
            print(first_page.get("text", "")[:300])
        else:
            print("No extracted records found.")

        print("=" * 60)


if __name__ == "__main__":
    main()
