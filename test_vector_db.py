
from pathlib import Path

import chromadb
import ollama


# ==========================================
# RAG-CyberIntel - MODULE 3 TEST
# Vector Database Verification
# ==========================================

PROJECT_ROOT = Path(__file__).resolve().parent

DB_PATH = PROJECT_ROOT / "data" / "vector_db"

COLLECTION_NAME = "cyberintel_documents"

MODEL = "nomic-embed-text"


def test_vector_database():

    print("\nRAG-CyberIntel - MODULE 3 TEST")
    print("-" * 45)

    # Step 1: Check database directory
    if not DB_PATH.exists():
        print("Vector database directory not found.")
        print("Run python -m ingestion.embedder first.")
        return

    # Step 2: Connect to ChromaDB
    client = chromadb.PersistentClient(
        path=str(DB_PATH)
    )

    # Step 3: Check collection
    collection_names = [
        item.name for item in client.list_collections()
    ]

    if COLLECTION_NAME not in collection_names:
        print("\nVector database collection not found.")
        print("Run python -m ingestion.embedder first.")
        return

    collection = client.get_collection(
        name=COLLECTION_NAME
    )

    # Step 4: Count stored vectors
    count = collection.count()

    print(f"\nTotal stored chunks: {count}")

    if count == 0:
        print("Collection is empty.")
        return

    # Step 5: Prepare search query
    query = (
        "What are the cybersecurity threats "
        "associated with malware and ransomware?"
    )

    # Step 6: Generate query embedding
    response = ollama.embed(
        model=MODEL,
        input="search_query: " + query
    )

    query_vector = response.embeddings[0]

    # Step 7: Search vector database
    results = collection.query(
        query_embeddings=[query_vector],
        n_results=min(3, count),
        include=[
            "documents",
            "metadatas",
            "distances"
        ]
    )

    # Step 8: Display results
    print("\nSimilarity search results:")
    print("-" * 45)

    for index, document in enumerate(
        results["documents"][0],
        start=1
    ):

        metadata = results["metadatas"][0][index - 1]

        distance = results["distances"][0][index - 1]

        chunk_id = results["ids"][0][index - 1]

        print(f"\nResult {index}")

        print("Chunk ID:", chunk_id)

        print(
            "Document:",
            metadata.get("filename", "Unknown")
        )

        print("Distance:", round(distance, 4))

        print("Text:", document[:300])

    print("\nMODULE 3 TEST SUCCESSFUL.")


if __name__ == "__main__":
    test_vector_database()
