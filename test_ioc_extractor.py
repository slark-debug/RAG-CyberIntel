
from ioc.ioc_extractor import extract_iocs

sample_text = """
A ransomware investigation identified the following indicators:

Attacker IP: 192.168.1.100
Malicious domain: malware-example.com
Suspicious URL: https://malware-example.com/payload.exe
Contact email: attacker@example.com

MD5:  d41d8cd98f00b204e9800998ecf8427e
SHA256: e3b0c44298fc1c149afbf4c8996fb924
        27ae41e4649b934ca495991b7852b855
"""

results = extract_iocs(
    sample_text,
    source="IOC Test Document"
)

print("\nIOC EXTRACTION TEST")
print("-" * 40)

for item in results:
    print(
        item["ioc_type"],
        "=>",
        item["value"]
    )

print("\nTotal IOCs detected:", len(results))
