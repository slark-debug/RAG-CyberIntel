from risk.risk_assessor import (
    assess_technique,
    get_risk_level,
    generate_recommendations,
    summarize_iocs
)


# --------------------------------------------------
# TEST 1: RISK LEVEL CLASSIFICATION
# --------------------------------------------------

print("\nTEST 1: RISK LEVEL CLASSIFICATION")

assert get_risk_level(90) == "CRITICAL"
assert get_risk_level(70) == "HIGH"
assert get_risk_level(50) == "MEDIUM"
assert get_risk_level(20) == "LOW"

print("Risk level classification passed!")


# --------------------------------------------------
# TEST 2: TECHNIQUE RISK SCORING
# --------------------------------------------------

print("\nTEST 2: TECHNIQUE RISK SCORING")

sample_technique = {
    "technique_id": "T1486",
    "technique_name": "Data Encrypted for Impact",
    "description": "Ransomware encrypts data to disrupt operations.",
    "confidence": "High",
    "evidence": [
        "Ransomware encryption activity identified",
        "Evidence of data encryption"
    ],
    "source_file": "research_paper_1.pdf",
    "page_number": 5
}

risk_result = assess_technique(sample_technique)

print("Technique:", risk_result["technique_name"])
print("Risk Score:", risk_result["risk_score"])
print("Risk Level:", risk_result["risk_level"])

assert 0 <= risk_result["risk_score"] <= 100
assert risk_result["risk_level"] == "CRITICAL"

print("Technique risk scoring passed!")


# --------------------------------------------------
# TEST 3: IOC SUMMARY
# --------------------------------------------------

print("\nTEST 3: IOC SUMMARY")

sample_iocs = {
    "iocs": [
        {
            "ioc_type": "IP_ADDRESS",
            "value": "192.168.1.100"
        },
        {
            "ioc_type": "DOMAIN",
            "value": "malware-example.com"
        },
        {
            "ioc_type": "IP_ADDRESS",
            "value": "203.0.113.45"
        }
    ]
}

ioc_result = summarize_iocs(sample_iocs)

print("Total IOCs:", ioc_result["total_iocs"])
print("IOC Types:", ioc_result["ioc_type_counts"])

assert ioc_result["total_iocs"] == 3
assert ioc_result["ioc_type_counts"]["IP_ADDRESS"] == 2
assert ioc_result["ioc_type_counts"]["DOMAIN"] == 1

print("IOC summary test passed!")


# --------------------------------------------------
# TEST 4: SECURITY RECOMMENDATIONS
# --------------------------------------------------

print("\nTEST 4: SECURITY RECOMMENDATIONS")

recommendations = generate_recommendations("CRITICAL")

for recommendation in recommendations:
    print("-", recommendation)

assert len(recommendations) > 0

print("Recommendation test passed!")


# --------------------------------------------------
# FINAL RESULT
# --------------------------------------------------

print("\n======================================")
print("ALL MODULE 9 TESTS PASSED")
print("======================================")