
from generation.report_generator import (
    initialize_retrieval,
    generate_threat_report
)


def test_report_generation():

    print("\nRAG-CyberIntel - MODULE 5 TEST")
    print("-" * 55)

    # Step 1: Initialize retrieval
    collection, documents, bm25 = (
        initialize_retrieval()
    )

    # Step 2: Test cybersecurity query
    query = (
        "Analyze ransomware attacks, their characteristics, "
        "detection methods and mitigation strategies."
    )

    # Step 3: Generate report
    result = generate_threat_report(
        query=query,
        collection=collection,
        documents=documents,
        bm25=bm25
    )

    # Step 4: Validate output
    assert result["report"], "Report is empty."

    assert result["sources"], "No evidence sources found."

    assert result["output_path"], "Report was not saved."

    print("\nTEST RESULTS")
    print("-" * 55)

    print("Report generated: YES")

    print(
        "Retrieved sources:",
        len(result["sources"])
    )

    print(
        "Citation validation:",
        result["citation_status"]
    )

    print(
        "Report location:",
        result["output_path"]
    )

    print("\nMODULE 5 TEST COMPLETED.")


if __name__ == "__main__":
    test_report_generation()
