
import json
import re
import csv

from pathlib import Path
from datetime import datetime


# --------------------------------------------------
# PROJECT CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

INPUT_DIR = PROJECT_ROOT / "data" / "processed"
KNOWLEDGE_BASE = PROJECT_ROOT / "mitre" / "mitre_techniques.json"

OUTPUT_DIR = PROJECT_ROOT / "outputs" / "mitre"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


# --------------------------------------------------
# LOAD MITRE TECHNIQUE KNOWLEDGE BASE
# --------------------------------------------------

def load_techniques():

    if not KNOWLEDGE_BASE.exists():
        raise FileNotFoundError(
            f"MITRE knowledge base not found: {KNOWLEDGE_BASE}"
        )

    with open(KNOWLEDGE_BASE, "r", encoding="utf-8") as file:
        techniques = json.load(file)

    if not isinstance(techniques, list):
        raise ValueError("MITRE knowledge base must contain a JSON list.")

    return techniques


# --------------------------------------------------
# LOAD PROCESSED DOCUMENT CHUNKS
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
            "No chunks.jsonl or chunks.json found in data/processed/"
        )

    print(f"Loading evidence: {input_file.name}")

    chunks = []

    with open(input_file, "r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            line = line.strip()

            if not line:
                continue

            try:
                record = json.loads(line)

                if isinstance(record, dict):
                    chunks.append(record)

            except json.JSONDecodeError as error:
                print(
                    f"Skipping invalid JSON at line {line_number}: {error}"
                )

    return chunks


# --------------------------------------------------
# NORMALIZE EVIDENCE TEXT
# --------------------------------------------------

def normalize_text(text):

    text = text.lower()
    text = re.sub(r"\s+", " ", text)

    return text.strip()


# --------------------------------------------------
# KEYWORD MATCHING
# --------------------------------------------------

def find_keyword_matches(text, keywords):

    normalized_text = normalize_text(text)

    matched_keywords = []

    for keyword in keywords:

        normalized_keyword = normalize_text(keyword)

        # Match complete words/phrases instead of partial words.
        pattern = (
            r"(?<!\w)"
            + re.escape(normalized_keyword)
            + r"(?!\w)"
        )

        if re.search(pattern, normalized_text):

            matched_keywords.append(keyword)

    return matched_keywords


# --------------------------------------------------
# CONFIDENCE SCORING
# --------------------------------------------------

def calculate_confidence(matched_keywords):

    count = len(matched_keywords)

    if count >= 3:
        return 85, "High"

    elif count == 2:
        return 65, "Medium"

    elif count == 1:
        return 40, "Low"

    return 0, "No Match"


# --------------------------------------------------
# EXTRACT EVIDENCE CONTEXT
# --------------------------------------------------

def get_evidence_context(text, matched_keywords):

    normalized_text = normalize_text(text)

    if not matched_keywords:
        return normalized_text[:500]

    first_keyword = normalize_text(matched_keywords[0])

    position = normalized_text.find(first_keyword)

    if position == -1:
        return normalized_text[:500]

    start = max(0, position - 150)
    end = min(len(normalized_text), position + 350)

    return normalized_text[start:end]


# --------------------------------------------------
# MITRE ATT&CK MAPPING ENGINE
# --------------------------------------------------

def map_techniques(chunks, techniques):

    mapped_results = []

    for chunk in chunks:

        evidence_text = chunk.get("text", "")

        if not isinstance(evidence_text, str) or not evidence_text.strip():
            continue

        metadata = chunk.get("metadata", {})

        if not isinstance(metadata, dict):
            metadata = {}

        filename = (
            metadata.get("filename")
            or chunk.get("filename")
            or "Unknown document"
        )

        page_number = (
            metadata.get("page_number")
            or chunk.get("page_number")
            or "Unknown"
        )

        chunk_id = (
            chunk.get("chunk_id")
            or chunk.get("chunk_index")
            or "Unknown"
        )

        for technique in techniques:

            matched_keywords = find_keyword_matches(
                evidence_text,
                technique.get("keywords", [])
            )

            if not matched_keywords:
                continue

            score, confidence = calculate_confidence(
                matched_keywords
            )

            result = {
                "technique_id": technique["technique_id"],
                "technique_name": technique["technique_name"],
                "tactic": technique["tactic"],
                "confidence_score": score,
                "confidence_level": confidence,
                "matched_keywords": matched_keywords,
                "description": technique.get("description", ""),
                "source": filename,
                "page_number": page_number,
                "chunk_id": chunk_id,
                "evidence": get_evidence_context(
                    evidence_text,
                    matched_keywords
                )
            }

            mapped_results.append(result)

    return mapped_results


# --------------------------------------------------
# DEDUPLICATE MAPPINGS
# --------------------------------------------------

def deduplicate_results(results):

    unique_results = {}

    for result in results:

        key = (
            result["technique_id"],
            str(result["source"]),
            str(result["page_number"]),
            str(result["chunk_id"])
        )

        existing = unique_results.get(key)

        if existing is None:
            unique_results[key] = result

        else:
            # Keep the stronger candidate score.
            if result["confidence_score"] > existing["confidence_score"]:
                unique_results[key] = result

    return list(unique_results.values())


# --------------------------------------------------
# SAVE JSON REPORT
# --------------------------------------------------

def save_json(results):

    output_file = OUTPUT_DIR / "mitre_attack_mapping.json"

    report = {
        "project": "RAG-CyberIntel",
        "module": "Module 7 - MITRE ATT&CK Mapping",
        "generated_at": datetime.now().isoformat(),
        "mapping_method": "Rule-based keyword matching",
        "total_mappings": len(results),
        "notice": (
            "Mappings are candidate matches based on keywords. "
            "They are not confirmed attacker behavior."
        ),
        "mappings": results
    }

    with open(output_file, "w", encoding="utf-8") as file:

        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False
        )

    print(f"\nJSON report saved: {output_file}")


# --------------------------------------------------
# SAVE CSV REPORT
# --------------------------------------------------

def save_csv(results):

    output_file = OUTPUT_DIR / "mitre_attack_mapping.csv"

    if not results:
        print("No mappings available for CSV export.")
        return

    fieldnames = list(results[0].keys())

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

        for result in results:

            row = result.copy()

            row["matched_keywords"] = "; ".join(
                row["matched_keywords"]
            )

            writer.writerow(row)

    print(f"CSV report saved: {output_file}")


# --------------------------------------------------
# DISPLAY RESULTS
# --------------------------------------------------

def display_results(results):

    print("\n" + "=" * 75)
    print("          RAG-CYBERINTEL - MITRE ATT&CK MAPPING")
    print("=" * 75)

    print(f"\nTotal candidate mappings: {len(results)}")

    tactic_counts = {}

    for result in results:

        tactic = result["tactic"]

        tactic_counts[tactic] = (
            tactic_counts.get(tactic, 0) + 1
        )

    print("\nTACTIC SUMMARY")

    for tactic, count in sorted(tactic_counts.items()):
        print(f"{tactic:<30}: {count}")

    print("\nTECHNIQUE DETAILS")
    print("-" * 75)

    for index, result in enumerate(results, start=1):

        print(f"\n{index}. {result['technique_id']} - "
              f"{result['technique_name']}")

        print(f"   Tactic     : {result['tactic']}")

        print(
            f"   Confidence : {result['confidence_level']} "
            f"({result['confidence_score']}%)"
        )

        print(
            "   Keywords   : "
            + ", ".join(result["matched_keywords"])
        )

        print(
            f"   Source     : {result['source']}, "
            f"Page {result['page_number']}"
        )

        print(f"   Evidence   : {result['evidence'][:250]}")

    print("\n" + "=" * 75)


# --------------------------------------------------
# MAIN FUNCTION
# --------------------------------------------------

def main():

    print("\nStarting Module 7: MITRE ATT&CK Mapping...")

    techniques = load_techniques()

    print(f"Loaded techniques: {len(techniques)}")

    chunks = load_chunks()

    print(f"Loaded evidence chunks: {len(chunks)}")

    if not chunks:
        print("No evidence chunks available.")
        return

    results = map_techniques(
        chunks,
        techniques
    )

    results = deduplicate_results(results)

    display_results(results)

    save_json(results)
    save_csv(results)

    print("\nModule 7 processing completed.")


if __name__ == "__main__":
    main()
