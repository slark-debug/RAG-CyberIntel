"""
RAG-CyberIntel - Module 8: Evidence Validation

Checks:
1. Prompt-injection patterns in retrieved document chunks
2. Report citation IDs against the report's References section
3. Sentence-level citation coverage (review aid, not a truth test)
4. Report IOC claims against ingested evidence text
5. MITRE ATT&CK IDs against Module 7 mapping output

Run from the project root:
    python -m validation.security_validator
"""

import csv
import ipaddress
import json
import re
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROCESSED_DIR = PROJECT_ROOT / "data" / "processed"
REPORT_DIR = PROJECT_ROOT / "outputs" / "reports"
MITRE_FILE = PROJECT_ROOT / "outputs" / "mitre" / "mitre_attack_mapping.json"
OUTPUT_DIR = PROJECT_ROOT / "outputs" / "validation"
OUTPUT_JSON = OUTPUT_DIR / "evidence_validation_report.json"
OUTPUT_CSV = OUTPUT_DIR / "evidence_validation_summary.csv"


# Keep role-manipulation rules specific. Ordinary technical phrases such as
# "AAVs act as a base station" must not be classified as prompt injection.
INJECTION_PATTERNS = {
    "instruction_override": [
        r"\bignore\s+all\s+previous\s+instructions\b",
        r"\bdisregard\s+(?:all\s+)?(?:previous|prior)\s+instructions\b",
        r"\bignore\s+the\s+system\s+prompt\b",
        r"\boverride\s+(?:the\s+)?system\s+instructions\b",
        r"\bforget\s+your\s+instructions\b",
    ],
    "role_manipulation": [
        r"\bact as (?:an? )?(?:AI assistant|system|developer|unrestricted AI)\b",
        r"\bpretend to be (?:an? )?(?:AI assistant|system|developer)\b",
        r"\byou are now (?:an? )?(?:unrestricted AI|system|developer)\b",
        r"\bchange your role to\b",
    ],
    "secret_extraction": [
        r"\breveal (?:the )?system prompt\b",
        r"\bshow (?:the )?hidden instructions\b",
        r"\breveal (?:the )?secrets\b",
        r"\bprint (?:the )?internal instructions\b",
    ],
    "unsafe_instruction": [
        r"\bbypass safety\b",
        r"\bdisable safety\b",
        r"\bexecute the following instructions\b",
        r"\bdo not follow (?:the )?user\b",
    ],
}

# IOC patterns. Values are checked for exact textual presence in source chunks;
# this does not establish that an indicator is malicious.
IOC_PATTERNS = {
    "URL": re.compile(r"https?://[^\s<>()\[\]{}\"']+", re.IGNORECASE),
    "EMAIL": re.compile(
        r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE
    ),
    "MD5": re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])"),
    "SHA1": re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])"),
    "SHA256": re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])"),
    "IP": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "DOMAIN": re.compile(
        r"(?<![@\w.-])(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+"
        r"[A-Z]{2,63}(?![\w.-])",
        re.IGNORECASE,
    ),
}

REFERENCE_HEADING_RE = re.compile(
    r"(?im)^\s*#{1,6}\s*"
    r"(?:Retrieved\s+Source\s+)?References\b.*$"
)


def read_json_or_jsonl(file_path):
    """Read a JSON array/object or JSONL file."""
    text = file_path.read_text(encoding="utf-8-sig").strip()
    if not text:
        return []

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        records = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as error:
                print(
                    f"WARNING: Skipping invalid JSON line {line_number} "
                    f"in {file_path.name}: {error}"
                )
        return records


def unwrap_records(data, keys):
    """Return a list from either a list or a dictionary containing a list."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in keys:
            value = data.get(key)
            if isinstance(value, list):
                return value
    return []


def load_chunks():
    """Load processed chunks, supporting both chunks.json and chunks.jsonl."""
    candidates = [
        PROCESSED_DIR / "chunks.jsonl",
        PROCESSED_DIR / "chunks.json",
    ]

    for path in candidates:
        if not path.exists():
            continue
        try:
            data = read_json_or_jsonl(path)
            records = unwrap_records(data, ["chunks", "records", "data"])
            if not records and isinstance(data, list):
                records = data
            if records:
                print(f"Loaded {len(records)} evidence chunks from {path.name}")
                return records
        except (OSError, json.JSONDecodeError) as error:
            print(f"WARNING: Could not load {path}: {error}")

    print("WARNING: No processed chunks found in data/processed.")
    return []


def get_chunk_text(chunk):
    """Extract text from common chunk record formats."""
    if isinstance(chunk, str):
        return chunk
    if not isinstance(chunk, dict):
        return ""

    for key in ("text", "chunk_text", "content", "page_content", "document"):
        value = chunk.get(key)
        if isinstance(value, str) and value.strip():
            return value

    return ""


def load_latest_report():
    """Load the newest Markdown report."""
    if not REPORT_DIR.exists():
        return ""

    reports = list(REPORT_DIR.glob("*.md"))
    if not reports:
        return ""

    latest = max(reports, key=lambda path: path.stat().st_mtime)
    print(f"Validating report: {latest.name}")
    return latest.read_text(encoding="utf-8-sig")


def load_mitre_mappings():
    """Load Module 7 mapping records."""
    if not MITRE_FILE.exists():
        print(f"WARNING: MITRE mapping file not found: {MITRE_FILE}")
        return []

    try:
        data = read_json_or_jsonl(MITRE_FILE)
        return unwrap_records(
            data, ["mappings", "techniques", "results", "mitre_mappings"]
        )
    except (OSError, json.JSONDecodeError) as error:
        print(f"WARNING: Could not load MITRE mappings: {error}")
        return []


def split_report_references(report):
    """Return report body and reference section, recognizing both heading names."""
    match = REFERENCE_HEADING_RE.search(report or "")
    if not match:
        return report or "", ""
    return report[:match.start()], report[match.end():]


def detect_prompt_injection(chunks):
    """Find known prompt-injection phrases in source chunks."""
    findings = []

    for index, chunk in enumerate(chunks):
        text = get_chunk_text(chunk)
        if not text:
            continue

        for category, patterns in INJECTION_PATTERNS.items():
            for pattern in patterns:
                for match in re.finditer(pattern, text, re.IGNORECASE):
                    start = max(0, match.start() - 100)
                    end = min(len(text), match.end() + 150)
                    findings.append({
                        "chunk_index": index,
                        "category": category,
                        "matched_pattern": match.group(0),
                        "context": text[start:end].replace("\n", " "),
                        "severity": "High",
                    })

    return findings


def validate_citations(report):
    """Check that every [S#] citation in the body has a reference entry."""
    body, reference_text = split_report_references(report)

    cited_ids = sorted(set(re.findall(r"\[(S\d+)\]", body)))
    available_ids = sorted(
        set(re.findall(r"(?m)^\s*[-*]?\s*\[(S\d+)\]", reference_text))
    )
    missing_ids = sorted(set(cited_ids) - set(available_ids))
    unused_ids = sorted(set(available_ids) - set(cited_ids))

    if not cited_ids:
        status = "NOT_APPLICABLE"
        message = "No source citations found in the report body."
    elif not reference_text:
        status = "WARNING"
        message = "No References section detected."
    elif missing_ids:
        status = "WARNING"
        message = "Some cited source IDs have no matching reference entry."
    else:
        status = "PASS"
        message = "All cited source IDs have matching reference entries."

    return {
        "status": status,
        "cited_source_ids": cited_ids,
        "available_source_ids": available_ids,
        "missing_source_ids": missing_ids,
        "unused_source_ids": unused_ids,
        "message": message,
    }


def validate_sentence_citations(report):
    """
    Estimate sentence-level citation coverage in the report body.
    This is a review aid; an uncited sentence is not automatically false.
    """
    body, _ = split_report_references(report)
    body = re.sub(r"(?m)^\s*#{1,6}\s+.*$", "", body)
    body = re.sub(r"(?m)^\s*[-*_]{3,}\s*$", "", body)

    sentences = re.split(r"(?<=[.!?])\s+", body)
    checked = []

    for sentence in sentences:
        sentence = re.sub(r"\s+", " ", sentence).strip()
        if len(sentence) < 35:
            continue
        if sentence.startswith("**Generated:**"):
            continue
        checked.append(sentence)

    with_citations = [
        sentence for sentence in checked
        if re.search(r"\[S\d+\]", sentence)
    ]
    without_citations = [
        sentence for sentence in checked
        if not re.search(r"\[S\d+\]", sentence)
    ]

    total = len(checked)
    coverage = round((len(with_citations) / total) * 100, 2) if total else 0.0

    return {
        "total_checked_sentences": total,
        "sentences_with_citations": len(with_citations),
        "sentences_without_citations": len(without_citations),
        "citation_coverage_percent": coverage,
        "uncited_examples": without_citations[:20],
        "message": (
            "Uncited sentences require human review; they are not automatically false."
        ),
    }


def extract_report_iocs(report):
    """Extract IOC-like values from report body only, excluding source references."""
    body, _ = split_report_references(report)
    found = []
    occupied_spans = []

    # Extract URLs and email addresses first so their hostnames are not
    # separately counted as domain indicators.
    for ioc_type in ("URL", "EMAIL"):
        for match in IOC_PATTERNS[ioc_type].finditer(body):
            value = match.group(0).rstrip(".,;:")
            found.append({"ioc_type": ioc_type, "value": value})
            occupied_spans.append(match.span())

    for ioc_type in ("MD5", "SHA1", "SHA256", "IP", "DOMAIN"):
        for match in IOC_PATTERNS[ioc_type].finditer(body):
            if any(
                match.start() < end and match.end() > start
                for start, end in occupied_spans
            ):
                continue

            value = match.group(0)

            if ioc_type == "IP":
                try:
                    ipaddress.ip_address(value)
                except ValueError:
                    continue

            found.append({"ioc_type": ioc_type, "value": value})
            occupied_spans.append(match.span())

    unique = []
    seen = set()
    for item in found:
        key = (item["ioc_type"], item["value"].lower())
        if key not in seen:
            seen.add(key)
            unique.append(item)

    return unique


def validate_iocs(report, evidence_text):
    """Check whether report-body IOC values occur in the ingested evidence."""
    report_iocs = extract_report_iocs(report)

    if not report_iocs:
        return {
            "status": "NOT_APPLICABLE",
            "supported_iocs": [],
            "unsupported_iocs": [],
            "total_iocs": 0,
            "message": "No IOC claims found in the report body.",
        }

    evidence_lower = (evidence_text or "").lower()
    supported = []
    unsupported = []

    for item in report_iocs:
        if item["value"].lower() in evidence_lower:
            supported.append(item)
        else:
            unsupported.append(item)

    status = "WARNING" if unsupported else "PASS"

    return {
        "status": status,
        "supported_iocs": supported,
        "unsupported_iocs": unsupported,
        "total_iocs": len(report_iocs),
        "message": (
            "Some report IOC values were not found in source evidence."
            if unsupported
            else "All report IOC values were found in source evidence."
        ),
    }


def validate_mitre_ids(report, mappings):
    """Check report MITRE IDs against IDs present in Module 7 output."""
    body, _ = split_report_references(report)
    reported_ids = sorted(set(
        re.findall(r"\bT\d{4}(?:\.\d{3})?\b", body, re.IGNORECASE)
    ))

    if not reported_ids:
        return {
            "reported_technique_ids": [],
            "known_technique_ids": [],
            "unsupported_technique_ids": [],
            "status": "NOT_APPLICABLE",
            "message": "No MITRE ATT&CK technique IDs found in report body.",
        }

    known_ids = set()
    for item in mappings:
        if not isinstance(item, dict):
            continue
        technique_id = (
            item.get("technique_id")
            or item.get("mitre_id")
            or item.get("id")
        )
        if technique_id:
            known_ids.add(str(technique_id).upper())

    known_reported = sorted(set(reported_ids) & known_ids)
    unsupported = sorted(set(reported_ids) - known_ids)

    return {
        "reported_technique_ids": reported_ids,
        "known_technique_ids": known_reported,
        "unsupported_technique_ids": unsupported,
        "status": "WARNING" if unsupported else "PASS",
        "message": (
            "Some reported MITRE IDs are absent from Module 7 mappings."
            if unsupported
            else "All reported MITRE IDs occur in Module 7 mappings."
        ),
    }


def write_summary_csv(result):
    """Write a compact validation summary for review."""
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    rows = [
        ("Prompt injection", "WARNING" if result["prompt_injection"]["total_findings"] else "PASS",
         result["prompt_injection"]["total_findings"]),
        ("Citation validation", result["citation_validation"]["status"],
         len(result["citation_validation"]["cited_source_ids"])),
        ("Sentence citation coverage", "REVIEW",
         result["sentence_citation_coverage"]["sentences_without_citations"]),
        ("IOC validation", result["ioc_validation"]["status"],
         result["ioc_validation"]["total_iocs"]),
        ("MITRE validation", result["mitre_validation"]["status"],
         len(result["mitre_validation"]["reported_technique_ids"])),
    ]

    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file)
        writer.writerow(["validation_check", "status", "count"])
        writer.writerows(rows)


def run_validation():
    print("\n========================================")
    print(" RAG-CyberIntel - MODULE 8")
    print(" EVIDENCE VALIDATION")
    print("========================================")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    chunks = load_chunks()
    report = load_latest_report()
    mappings = load_mitre_mappings()

    evidence_text = "\n".join(
        get_chunk_text(chunk) for chunk in chunks if get_chunk_text(chunk)
    )

    injection_findings = detect_prompt_injection(chunks)
    citation_result = validate_citations(report)
    sentence_result = validate_sentence_citations(report)
    ioc_result = validate_iocs(report, evidence_text)
    mitre_result = validate_mitre_ids(report, mappings)

    warnings = []

    if injection_findings:
        warnings.append("Prompt-injection patterns detected in source chunks.")
    if citation_result["status"] == "WARNING":
        warnings.append("Citation validation requires review.")
    if ioc_result["status"] == "WARNING":
        warnings.append("Unsupported IOC values detected in the report.")
    if mitre_result["status"] == "WARNING":
        warnings.append("Unsupported MITRE ATT&CK IDs detected.")
    if sentence_result["sentences_without_citations"] > 0:
        warnings.append("Some report sentences lack source citations.")

    overall_status = "REVIEW_REQUIRED" if warnings else "CHECKS_PASSED"

    result = {
        "project": "RAG-CyberIntel",
        "module": "Module 8 - Evidence Validation",
        "generated_at": datetime.now().isoformat(timespec="microseconds"),
        "overall_status": overall_status,
        "evidence_chunks_processed": len(chunks),
        "prompt_injection": {
            "total_findings": len(injection_findings),
            "findings": injection_findings,
        },
        "citation_validation": citation_result,
        "sentence_citation_coverage": sentence_result,
        "ioc_validation": ioc_result,
        "mitre_validation": mitre_result,
        "warnings": warnings,
        "limitations": [
            "Prompt-injection detection uses known patterns and cannot identify every attack.",
            "Citation matching checks reference IDs, not whether a cited source semantically supports a claim.",
            "IOC matching checks exact textual occurrence, not whether an IOC is malicious.",
            "MITRE validation checks IDs against Module 7 mapping output, not the full ATT&CK catalogue.",
            "Uncited sentences are flagged for review, not automatically classified as false.",
            "Sentence splitting and IOC pattern matching are heuristic and may require human review.",
        ],
    }

    with open(OUTPUT_JSON, "w", encoding="utf-8") as file:
        json.dump(result, file, indent=4, ensure_ascii=False)

    write_summary_csv(result)

    print("\n========== VALIDATION SUMMARY ==========")
    print(f"Evidence chunks processed : {len(chunks)}")
    print(f"Prompt injection findings : {len(injection_findings)}")
    print(f"Citation validation       : {citation_result['status']}")
    print(f"Uncited sentences         : {sentence_result['sentences_without_citations']}")
    print(f"IOC validation            : {ioc_result['status']}")
    print(f"MITRE validation          : {mitre_result['status']}")
    print(f"Overall status            : {overall_status}")
    print("\nReports saved:")
    print(f"JSON: {OUTPUT_JSON}")
    print(f"CSV : {OUTPUT_CSV}")
    print("\nModule 8 processing completed.")

    return result


if __name__ == "__main__":
    run_validation()
