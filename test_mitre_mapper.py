
from mitre.mitre_mapper import (
    load_techniques,
    map_techniques,
    deduplicate_results
)

sample_chunks = [
    {
        "chunk_id": "test_001",
        "filename": "ransomware_test.pdf",
        "page_number": 5,
        "text": """
        The ransomware attack encrypted files on the victim system.
        The attackers deployed ransomware and encrypted victim data.
        They deleted shadow copies and disabled backups to prevent
        system recovery.
        """
    },
    {
        "chunk_id": "test_002",
        "filename": "ransomware_test.pdf",
        "page_number": 6,
        "text": """
        The attacker used PowerShell commands to download a malicious
        payload and execute the malware.
        """
    }
]

techniques = load_techniques()

results = map_techniques(
    sample_chunks,
    techniques
)

results = deduplicate_results(results)

print("\nMITRE MAPPING TEST")
print("-" * 50)

for result in results:

    print(
        result["technique_id"],
        "-",
        result["technique_name"],
        "|",
        result["confidence_level"]
    )

print("\nTotal candidate mappings:", len(results))

assert any(
    item["technique_id"] == "T1486"
    for item in results
), "T1486 mapping was not detected"

assert any(
    item["technique_id"] == "T1490"
    for item in results
), "T1490 mapping was not detected"

print("\nMITRE mapping test passed!")
