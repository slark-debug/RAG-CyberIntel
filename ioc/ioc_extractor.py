
import re
import json
import csv
import ipaddress
from pathlib import Path
from datetime import datetime
from urllib.parse import urlsplit

# --------------------------------------------------
# PROJECT PATHS
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

INPUT_DIR = PROJECT_ROOT / "data" / "processed"
OUTPUT_DIR = PROJECT_ROOT / "outputs" / "iocs"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# --------------------------------------------------
# IOC PATTERNS
# --------------------------------------------------

PATTERNS = {
    "URL": re.compile(
        r"https?://[^\s<>\"']+",
        re.IGNORECASE
    ),

    "EMAIL": re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    ),

    "MD5": re.compile(
        r"(?<![a-fA-F0-9])[a-fA-F0-9]{32}(?![a-fA-F0-9])"
    ),

    "SHA1": re.compile(
        r"(?<![a-fA-F0-9])[a-fA-F0-9]{40}(?![a-fA-F0-9])"
    ),

    "SHA256": re.compile(
        r"(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])"
    ),

    "IP_ADDRESS": re.compile(
        r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"
    ),

    "DOMAIN": re.compile(
        r"(?<![@\w-])(?:[a-zA-Z0-9-]+\.)+"
        r"[a-zA-Z]{2,}(?![\w-])",
        re.IGNORECASE
    )
}


# --------------------------------------------------
# VALIDATION FUNCTIONS
# --------------------------------------------------

def clean_ioc(value):
    """Remove punctuation around an extracted indicator."""

    return value.strip(".,;:!?)]}\"'<>(")


def validate_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def validate_domain(value):
    value = value.lower().rstrip(".")

    if len(value) > 253:
        return False

    labels = value.split(".")

    if len(labels) < 2:
        return False

    for label in labels:
        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not re.fullmatch(r"[a-z0-9-]+", label)
        ):
            return False

    # Avoid treating IP addresses as domains.
    return not validate_ip(value)


def validate_url(value):
    try:
        parsed = urlsplit(value)

        if parsed.scheme.lower() not in ("http", "https"):
            return False

        if not parsed.hostname:
            return False

        return (
            validate_ip(parsed.hostname)
            or validate_domain(parsed.hostname)
        )

    except (ValueError, TypeError):
        return False


# --------------------------------------------------
# IOC EXTRACTION
# --------------------------------------------------

def extract_iocs(text, source=None):
    """
    Extract IOCs from text.

    Returns a list of structured IOC records.
    """

    if not isinstance(text, str) or not text.strip():
        return []

    extracted = {}

    for ioc_type, pattern in PATTERNS.items():

        for match in pattern.finditer(text):

            value = clean_ioc(match.group())

            if not value:
                continue

            valid = True

            if ioc_type == "IP_ADDRESS":
                valid = validate_ip(value)

            elif ioc_type == "DOMAIN":
                valid = validate_domain(value)

            elif ioc_type == "URL":
                valid = validate_url(value)

            if not valid:
                continue

            normalized = value.lower()

            if ioc_type in ("MD5", "SHA1", "SHA256"):
                normalized = normalized.lower()

            key = (ioc_type, normalized)

            if key not in extracted:

                start = max(0, match.start() - 100)
                end = min(len(text), match.end() + 100)

                extracted[key] = {
                    "ioc_type": ioc_type,
                    "value": value,
                    "source": source or "Unknown",
                    "context": text[start:end].replace("\n", " ")
                }

    return list(extracted.values())


# --------------------------------------------------
# LOAD JSONL CHUNKS
# --------------------------------------------------

def load_chunks():

    possible_files = [
        INPUT_DIR / "chunks.jsonl",
        INPUT_DIR / "chunks.json"
    ]

    input_file = next(
        (path for path in possible_files if path.exists()),
        None
    )

    if input_file is None:
        raise FileNotFoundError(
            "No chunks file found in data/processed/"
        )

    print(f"Loading chunks from: {input_file.name}")

    chunks = []

    with open(input_file, "r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            line = line.strip()

            if not line:
                continue

            try:
                chunk = json.loads(line)
                chunks.append(chunk)

            except json.JSONDecodeError as error:
                print(
                    f"Skipping invalid JSON at line "
                    f"{line_number}: {error}"
                )

    return chunks


# --------------------------------------------------
# PROCESS EVIDENCE CHUNKS
# --------------------------------------------------

def extract_from_evidence(evidence_chunks):

    all_iocs = {}

    for chunk in evidence_chunks:

        text = chunk.get("text", "")

        metadata = chunk.get("metadata", {})

        if not isinstance(metadata, dict):
            metadata = {}

        source = (
            metadata.get("filename")
            or chunk.get("filename")
            or "Unknown document"
        )

        page = (
            metadata.get("page_number")
            or chunk.get("page_number")
            or "Unknown"
        )

        source_reference = f"{source}, page {page}"

        results = extract_iocs(
            text=text,
            source=source_reference
        )

        for item in results:

            key = (
                item["ioc_type"],
                item["value"].lower()
            )

            if key not in all_iocs:
                all_iocs[key] = item

            else:
                # Preserve additional source references.
                existing = all_iocs[key]

                if source_reference not in existing["source"]:
                    existing["source"] += "; " + source_reference

    return list(all_iocs.values())


# --------------------------------------------------
# SAVE JSON RESULTS
# --------------------------------------------------

def save_json(iocs):

    output_file = OUTPUT_DIR / "extracted_iocs.json"

    with open(output_file, "w", encoding="utf-8") as file:

        json.dump(
            {
                "project": "RAG-CyberIntel",
                "module": "Module 6 - IOC Extraction",
                "generated_at": datetime.now().isoformat(),
                "total_iocs": len(iocs),
                "iocs": iocs
            },
            file,
            indent=4,
            ensure_ascii=False
        )

    print(f"\nJSON saved: {output_file}")


# --------------------------------------------------
# SAVE CSV RESULTS
# --------------------------------------------------

def save_csv(iocs):

    output_file = OUTPUT_DIR / "extracted_iocs.csv"

    fieldnames = [
        "ioc_type",
        "value",
        "source",
        "context"
    ]

    with open(
        output_file,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(iocs)

    print(f"CSV saved: {output_file}")


# --------------------------------------------------
# DISPLAY RESULTS
# --------------------------------------------------

def display_results(iocs):

    print("\n" + "=" * 65)
    print("       RAG-CYBERINTEL - IOC EXTRACTION RESULTS")
    print("=" * 65)

    print(f"\nTotal unique IOCs detected: {len(iocs)}")

    counts = {}

    for item in iocs:
        ioc_type = item["ioc_type"]
        counts[ioc_type] = counts.get(ioc_type, 0) + 1

    print("\nIOC CATEGORY SUMMARY")

    for category, count in sorted(counts.items()):
        print(f"{category:<15}: {count}")

    print("\nEXTRACTED INDICATORS")
    print("-" * 65)

    for index, item in enumerate(iocs, start=1):

        print(f"\n{index}. Type   : {item['ioc_type']}")
        print(f"   Value  : {item['value']}")
        print(f"   Source : {item['source']}")

    print("\n" + "=" * 65)


# --------------------------------------------------
# MAIN
# --------------------------------------------------

def main():

    print("\nStarting Module 6: IOC Extraction...")

    chunks = load_chunks()

    if not chunks:
        print("No valid evidence chunks found.")
        return

    print(f"Loaded evidence chunks: {len(chunks)}")

    iocs = extract_from_evidence(chunks)

    display_results(iocs)

    save_json(iocs)
    save_csv(iocs)

    print("\nModule 6 processing finished.")


if __name__ == "__main__":
    main()
