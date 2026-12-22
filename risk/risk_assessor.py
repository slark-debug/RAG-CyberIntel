import csv
import json
import re
from pathlib import Path
from datetime import datetime


# --------------------------------------------------
# PROJECT PATHS
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

MITRE_FILE = PROJECT_ROOT / "outputs" / "mitre" / "mitre_attack_mapping.json"
IOC_FILE = PROJECT_ROOT / "outputs" / "iocs" / "extracted_iocs.json"
VALIDATION_FILE = (
    PROJECT_ROOT / "outputs" / "validation" /
    "evidence_validation_report.json"
)

OUTPUT_DIR = PROJECT_ROOT / "outputs" / "risk"

OUTPUT_JSON = OUTPUT_DIR / "risk_assessment.json"
OUTPUT_CSV = OUTPUT_DIR / "risk_assessment.csv"


# --------------------------------------------------
# RISK LEVEL THRESHOLDS
# --------------------------------------------------

def get_risk_level(score):
    if score >= 80:
        return "CRITICAL"
    elif score >= 60:
        return "HIGH"
    elif score >= 40:
        return "MEDIUM"
    else:
        return "LOW"


# --------------------------------------------------
# JSON LOADING
# --------------------------------------------------

def load_json_file(file_path):
    if not file_path.exists():
        print(f"WARNING: Input file not found: {file_path}")
        return {}

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            return json.load(file)

    except json.JSONDecodeError as error:
        print(f"ERROR: Invalid JSON in {file_path}: {error}")
        return {}


def extract_records(data, possible_keys):
    """
    Supports JSON lists and dictionaries containing lists.
    """

    if isinstance(data, list):
        return data

    if isinstance(data, dict):
        for key in possible_keys:
            value = data.get(key)

            if isinstance(value, list):
                return value

    return []


# --------------------------------------------------
# CONFIDENCE NORMALIZATION
# --------------------------------------------------

def normalize_confidence(value):
    if isinstance(value, (int, float)):
        return max(0, min(100, float(value)))

    if isinstance(value, str):
        value = value.strip().lower()

        if value in ("high", "strong"):
            return 85

        if value in ("medium", "moderate"):
            return 65

        if value in ("low", "weak"):
            return 40

        match = re.search(r"\d+(?:\.\d+)?", value)

        if match:
            return max(0, min(100, float(match.group())))

    return 50


# --------------------------------------------------
# IMPACT ASSESSMENT
# --------------------------------------------------

def calculate_impact(technique):
    text = " ".join([
        str(technique.get("technique_name", "")),
        str(technique.get("name", "")),
        str(technique.get("description", "")),
        str(technique.get("tactic", "")),
        str(technique.get("tactics", "")),
    ]).lower()

    critical_keywords = [
        "data encryption",
        "data destruction",
        "ransomware",
        "exfiltration",
        "credential dumping",
        "destruction",
        "impact",
        "data theft",
    ]

    high_keywords = [
        "privilege escalation",
        "lateral movement",
        "command and control",
        "remote access",
        "persistence",
        "defense evasion",
        "execution",
    ]

    medium_keywords = [
        "discovery",
        "reconnaissance",
        "phishing",
        "initial access",
        "collection",
    ]

    if any(word in text for word in critical_keywords):
        return 95

    if any(word in text for word in high_keywords):
        return 80

    if any(word in text for word in medium_keywords):
        return 60

    return 45


# --------------------------------------------------
# LIKELIHOOD ASSESSMENT
# --------------------------------------------------

def calculate_likelihood(technique):
    confidence = normalize_confidence(
        technique.get(
            "confidence",
            technique.get("confidence_score", "Medium")
        )
    )

    evidence = technique.get("evidence", [])

    if not isinstance(evidence, list):
        evidence = [evidence] if evidence else []

    evidence_count = len(evidence)

    # Evidence contribution is capped.
    evidence_bonus = min(evidence_count * 5, 15)

    likelihood = min(100, confidence + evidence_bonus)

    return round(likelihood, 2)


# --------------------------------------------------
# TECHNIQUE RISK SCORING
# --------------------------------------------------

def assess_technique(technique):
    technique_id = technique.get("technique_id", "UNKNOWN")
    technique_name = technique.get(
        "technique_name", "Unknown Technique"
    )

    impact = calculate_impact(technique)

    confidence = normalize_confidence(
        technique.get("confidence_score", "Medium")
    )

    evidence = technique.get("evidence", [])

    if not isinstance(evidence, list):
        evidence = [evidence] if evidence else []

    evidence_count = len(evidence)

    evidence_bonus = min(evidence_count * 5, 15)
    likelihood = min(100, confidence + evidence_bonus)

    likelihood = round(likelihood, 2)

    risk_score = (
        (impact * 0.45)
        + (likelihood * 0.35)
        + (confidence * 0.20)
    )

    risk_score = round(min(100, max(0, risk_score)), 2)

    return {
        "technique_id": str(technique_id),
        "technique_name": str(technique_name),
        "tactic": technique.get("tactic", ""),
        "impact_score": impact,
        "likelihood_score": likelihood,
        "confidence_score": confidence,
        "risk_score": risk_score,
        "risk_level": get_risk_level(risk_score),
        "evidence_count": evidence_count,
        "evidence": evidence,
        "source_files": technique.get("source_files", []),
        "page_numbers": technique.get("page_numbers", []),
        "chunk_ids": technique.get("chunk_ids", []),
        "matched_keywords": technique.get(
            "matched_keywords", []
        )
    }



# --------------------------------------------------
# GROUP DUPLICATE MITRE TECHNIQUES
# --------------------------------------------------

def group_techniques(techniques):
    """
    Groups repeated MITRE technique matches by technique ID.
    Preserves all associated evidence and provenance.
    """

    grouped = {}

    for item in techniques:
        if not isinstance(item, dict):
            continue

        technique_id = str(
            item.get("technique_id")
            or item.get("mitre_id")
            or item.get("id")
            or "UNKNOWN"
        )

        if technique_id not in grouped:
            grouped[technique_id] = {
                "technique_id": technique_id,
                "technique_name": item.get(
                    "technique_name",
                    item.get("name", "Unknown Technique")
                ),
                "tactic": item.get("tactic", ""),
                "description": item.get("description", ""),
                "confidence_score": normalize_confidence(
                    item.get(
                        "confidence_score",
                        item.get("confidence", "Medium")
                    )
                ),
                "matched_keywords": [],
                "evidence": [],
                "source_files": [],
                "page_numbers": [],
                "chunk_ids": []
            }

        group = grouped[technique_id]

        # Keep the highest recorded confidence.
        group["confidence_score"] = max(
            group["confidence_score"],
            normalize_confidence(
                item.get(
                    "confidence_score",
                    item.get("confidence", "Medium")
                )
            )
        )

        # Preserve unique matched keywords.
        keywords = item.get("matched_keywords", [])

        if isinstance(keywords, list):
            for keyword in keywords:
                if keyword not in group["matched_keywords"]:
                    group["matched_keywords"].append(keyword)

        # Preserve evidence with its source information.
        evidence_record = {
            "text": item.get("evidence", ""),
            "source": item.get("source", item.get("source_file", "")),
            "page_number": item.get("page_number", ""),
            "chunk_id": item.get("chunk_id", "")
        }

        if evidence_record not in group["evidence"]:
            group["evidence"].append(evidence_record)

        source = evidence_record["source"]
        if source and source not in group["source_files"]:
            group["source_files"].append(source)

        page = evidence_record["page_number"]
        if page and page not in group["page_numbers"]:
            group["page_numbers"].append(page)

        chunk_id = evidence_record["chunk_id"]
        if chunk_id and chunk_id not in group["chunk_ids"]:
            group["chunk_ids"].append(chunk_id)

    return list(grouped.values())







# --------------------------------------------------
# IOC SUMMARY
# --------------------------------------------------

def summarize_iocs(ioc_data):
    iocs = extract_records(
        ioc_data,
        ["iocs", "indicators", "extracted_iocs", "results"]
    )

    counts = {}

    for item in iocs:
        if not isinstance(item, dict):
            continue

        ioc_type = str(
            item.get("ioc_type", item.get("type", "UNKNOWN"))
        ).upper()

        counts[ioc_type] = counts.get(ioc_type, 0) + 1

    return {
        "total_iocs": len(iocs),
        "ioc_type_counts": counts
    }


# --------------------------------------------------
# RECOMMENDATIONS
# --------------------------------------------------

def generate_recommendations(risk_level):
    recommendations = {
        "CRITICAL": [
            "Immediately isolate affected systems where compromise is suspected.",
            "Activate the incident response process.",
            "Preserve forensic evidence and system logs.",
            "Block confirmed malicious indicators after verification.",
            "Review backups and recovery procedures."
        ],

        "HIGH": [
            "Investigate affected endpoints and servers.",
            "Review authentication and access logs.",
            "Apply relevant security patches.",
            "Monitor suspicious network connections.",
            "Strengthen endpoint detection and response."
        ],

        "MEDIUM": [
            "Monitor relevant indicators and suspicious activities.",
            "Review firewall and endpoint security logs.",
            "Verify system configurations and access permissions.",
            "Update threat detection rules."
        ],

        "LOW": [
            "Continue routine security monitoring.",
            "Keep threat intelligence and detection rules updated.",
            "Review findings during regular security assessments."
        ]
    }

    return recommendations.get(risk_level, [])


# --------------------------------------------------
# COMPLETE RISK ASSESSMENT
# --------------------------------------------------

def run_risk_assessment():
    print("\n========================================")
    print(" RAG-CyberIntel - MODULE 9")
    print(" CYBERSECURITY RISK ASSESSMENT")
    print("========================================")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    json_path = OUTPUT_DIR / "risk_assessment.json"

    csv_path = OUTPUT_DIR / "risk_assessment.csv"

    mitre_data = load_json_file(MITRE_FILE)
    ioc_data = load_json_file(IOC_FILE)
    validation_data = load_json_file(VALIDATION_FILE)

    techniques = extract_records(
        mitre_data,
        ["mappings", "techniques", "results", "mitre_mappings"]
    )

    if not techniques:
        print("\nNo MITRE technique mappings found.")
        print("Run Module 7 and check:")
        print(MITRE_FILE)
        return None

    print(f"\nMITRE findings loaded: {len(techniques)}")


    grouped_techniques = group_techniques(techniques)
    print(f"Unique MITRE techniques: {len(grouped_techniques)}")

    assessed_findings = []

    for technique in grouped_techniques:
        assessed_findings.append(assess_technique(technique))

    if not assessed_findings:
        print("No valid technique records found.")
        return None


    # Overall risk is the highest individual technique score.
    overall_score = max(
        item["risk_score"] for item in assessed_findings
    )

    overall_level = get_risk_level(overall_score)

    ioc_summary = summarize_iocs(ioc_data)

    validation_status = validation_data.get(
        "overall_status",
        "NOT_AVAILABLE"
    ) if isinstance(validation_data, dict) else "NOT_AVAILABLE"

    result = {
        "project": "RAG-CyberIntel",
        "module": "Module 9 - Risk Assessment",
        "generated_at": datetime.now().isoformat(
            timespec="seconds"
        ),
"scoring_method": {
    "impact_weight": 0.45,
    "likelihood_weight": 0.35,
    "confidence_weight": 0.20,
    "overall_score_method": "Maximum risk score among unique MITRE technique IDs",
    "evidence_bonus_method": "5 points per evidence record, capped at 15",
    "duplicate_handling": "Group by technique ID and preserve unique evidence records"
},        "overall_risk_score": overall_score,
        "overall_risk_level": overall_level,
        "total_techniques_assessed": len(assessed_findings),
"total_technique_matches": len(techniques),
        "ioc_summary": ioc_summary,
        "evidence_validation_status": validation_status,
        "recommendations": generate_recommendations(
            overall_level
        ),
        "findings": assessed_findings,
        "limitations": [
            "Risk scores are heuristic estimates, not calibrated probabilities.",
            "MITRE mappings are candidate technique matches, not confirmed attacker behavior.",
            "IOC counts do not establish that an indicator is malicious.",
            "The overall score uses the highest individual technique score."
        ]
    }

    # Save JSON report.
    with open(OUTPUT_JSON, "w", encoding="utf-8") as file:
        json.dump(result, file, indent=4, ensure_ascii=False)

    # Save CSV report.
    
    with open(
        csv_path,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        fieldnames = [
            "technique_id",
            "technique_name",
            "tactic",
            "impact_score",
            "likelihood_score",
            "confidence_score",
            "risk_score",
            "risk_level",
            "evidence_count",
            "source_files",
            "page_numbers"
        ]

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()

        for finding in assessed_findings:
            writer.writerow({
                "technique_id": finding["technique_id"],
                "technique_name": finding["technique_name"],
                "tactic": finding["tactic"],
                "impact_score": finding["impact_score"],
                "likelihood_score": finding["likelihood_score"],
                "confidence_score": finding["confidence_score"],
                "risk_score": finding["risk_score"],
                "risk_level": finding["risk_level"],
                "evidence_count": finding["evidence_count"],
                "source_files": "; ".join(finding["source_files"]),
                "page_numbers": "; ".join(
                    str(page) for page in finding["page_numbers"]
                )
            })


    # Display summary.
    print("\n========== RISK SUMMARY ==========")
    print(f"Overall Risk Score : {overall_score}/100")
    print(f"Overall Risk Level : {overall_level}")
    print(f"Techniques Assessed: {len(assessed_findings)}")
    print(f"Total IOCs         : {ioc_summary['total_iocs']}")
    print(f"Validation Status  : {validation_status}")

    print("\n========== TECHNIQUE FINDINGS ==========")

    for finding in assessed_findings:
        print(
            f"\n{finding['technique_id']} - "
            f"{finding['technique_name']}"
        )

        print(f"Risk Score : {finding['risk_score']}")
        print(f"Risk Level : {finding['risk_level']}")

    print("\n========== RECOMMENDATIONS ==========")

    for recommendation in result["recommendations"]:
        print(f"- {recommendation}")

    print("\nReports saved successfully:")
    print(f"JSON: {OUTPUT_JSON}")
    print(f"CSV : {OUTPUT_CSV}")

    print("\nModule 9 processing completed.")

    return result


# --------------------------------------------------
# MAIN
# --------------------------------------------------

if __name__ == "__main__":
    run_risk_assessment()