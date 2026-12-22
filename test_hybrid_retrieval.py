
from retrieval.hybrid_retriever import (
    connect_database,
    load_documents,
    initialize_bm25,
    hybrid_retrieve,
    display_results
)


def test_hybrid_retrieval():

    print("\nRAG-CyberIntel - MODULE 4 TEST")
    print("-" * 50)

    # 1. Connect database
    collection = connect_database()

    # 2. Load stored chunks
    documents = load_documents(collection)

    # 3. Initialize BM25
    bm25 = initialize_bm25(documents)

    # 4. Test cybersecurity query
    query = (
        "Explain ransomware attacks, "
        "malware detection and threat analysis."
    )

    # 5. Execute hybrid retrieval
    results = hybrid_retrieve(
        query=query,
        collection=collection,
        documents=documents,
        bm25=bm25,
        top_k=5
    )

    # 6. Display results
    display_results(results)

    # 7. Validate output
    if not results:
        raise RuntimeError(
            "Hybrid retrieval returned no results."
        )

    print("\nMODULE 4 TEST SUCCESSFUL.")

    print(
        "Retrieved chunks:",
        len(results)
    )


if __name__ == "__main__":
    test_hybrid_retrieval()
