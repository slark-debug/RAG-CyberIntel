
import re
from pathlib import Path

import chromadb
import ollama
from rank_bm25 import BM25Okapi


# ==============================================
# RAG-CyberIntel - MODULE 4
# HYBRID RETRIEVAL SYSTEM
# Semantic Search + BM25 + RRF
# ==============================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DB_PATH = PROJECT_ROOT / "data" / "vector_db"

COLLECTION_NAME = "cyberintel_documents"

EMBEDDING_MODEL = "nomic-embed-text"

# Retrieval configuration
TOP_K = 5
CANDIDATE_K = 20
RRF_K = 60
BATCH_SIZE = 500


# ==============================================
# 1. CONNECT TO CHROMADB
# ==============================================

def connect_database():

    if not DB_PATH.exists():
        raise FileNotFoundError(
            "Vector database not found. "
            "Complete Module 3 first."
        )

    client = chromadb.PersistentClient(
        path=str(DB_PATH)
    )

    collection_names = [
        item.name for item in client.list_collections()
    ]

    if COLLECTION_NAME not in collection_names:
        raise RuntimeError(
            "Collection not found. "
            "Run Module 3 embedding generation first."
        )

    collection = client.get_collection(
        name=COLLECTION_NAME
    )

    if collection.count() == 0:
        raise RuntimeError("Vector database is empty.")

    print("Connected to ChromaDB successfully.")

    return collection


# ==============================================
# 2. LOAD DOCUMENTS FROM VECTOR DATABASE
# ==============================================

def load_documents(collection):

    documents = []

    total = collection.count()

    print(f"Loading {total} stored chunks...")

    for offset in range(0, total, BATCH_SIZE):

        batch = collection.get(
            limit=BATCH_SIZE,
            offset=offset,
            include=[
                "documents",
                "metadatas"
            ]
        )

        ids = batch["ids"]
        texts = batch["documents"]
        metadatas = batch["metadatas"]

        for chunk_id, text, metadata in zip(
            ids, texts, metadatas
        ):

            if not text or not text.strip():
                continue

            documents.append({
                "id": chunk_id,
                "text": text,
                "metadata": metadata or {}
            })

    if not documents:
        raise RuntimeError(
            "No documents available for retrieval."
        )

    print(f"Loaded {len(documents)} documents.")

    return documents


# ==============================================
# 3. TEXT TOKENIZATION FOR BM25
# ==============================================

def tokenize(text):

    return re.findall(
        r"[a-zA-Z0-9_./:-]+",
        text.lower()
    )


# ==============================================
# 4. INITIALIZE BM25 SEARCH
# ==============================================

def initialize_bm25(documents):

    tokenized_corpus = [
        tokenize(document["text"])
        for document in documents
    ]

    bm25 = BM25Okapi(tokenized_corpus)

    print("BM25 keyword retrieval initialized.")

    return bm25


# ==============================================
# 5. SEMANTIC SEARCH USING CHROMADB
# ==============================================

def semantic_search(collection, query):

    response = ollama.embed(
        model=EMBEDDING_MODEL,
        input="search_query: " + query
    )

    query_vector = response.embeddings[0]

    result_count = min(
        CANDIDATE_K,
        collection.count()
    )

    results = collection.query(
        query_embeddings=[query_vector],
        n_results=result_count,
        include=[
            "documents",
            "metadatas",
            "distances"
        ]
    )

    semantic_results = []

    for index, chunk_id in enumerate(
        results["ids"][0]
    ):

        semantic_results.append({
            "id": chunk_id,
            "rank": index + 1,
            "distance": results["distances"][0][index]
        })

    return semantic_results


# ==============================================
# 6. KEYWORD SEARCH USING BM25
# ==============================================

def keyword_search(bm25, documents, query):

    query_tokens = tokenize(query)

    scores = bm25.get_scores(query_tokens)

    ranked_indices = sorted(
        range(len(scores)),
        key=lambda index: scores[index],
        reverse=True
    )

    keyword_results = []

    for index in ranked_indices[:CANDIDATE_K]:

        # Ignore documents with no matching terms
        if scores[index] <= 0:
            continue

        keyword_results.append({
            "id": documents[index]["id"],
            "rank": len(keyword_results) + 1,
            "bm25_score": float(scores[index])
        })

    return keyword_results


# ==============================================
# 7. RECIPROCAL RANK FUSION
# ==============================================

def reciprocal_rank_fusion(
    semantic_results,
    keyword_results
):

    fused_scores = {}

    # Semantic ranking contribution
    for result in semantic_results:

        chunk_id = result["id"]

        fused_scores.setdefault(
            chunk_id, 0.0
        )

        fused_scores[chunk_id] += (
            1.0 / (RRF_K + result["rank"])
        )

    # BM25 ranking contribution
    for result in keyword_results:

        chunk_id = result["id"]

        fused_scores.setdefault(
            chunk_id, 0.0
        )

        fused_scores[chunk_id] += (
            1.0 / (RRF_K + result["rank"])
        )

    ranked_results = sorted(
        fused_scores.items(),
        key=lambda item: item[1],
        reverse=True
    )

    return ranked_results


# ==============================================
# 8. COMPLETE HYBRID RETRIEVAL
# ==============================================

def hybrid_retrieve(
    query,
    collection,
    documents,
    bm25,
    top_k=TOP_K
):

    if not query.strip():
        raise ValueError("Query cannot be empty.")

    print("\nProcessing cybersecurity query...")
    print("Query:", query)

    # Semantic retrieval
    semantic_results = semantic_search(
        collection,
        query
    )

    print(
        "Semantic results:",
        len(semantic_results)
    )

    # Keyword retrieval
    keyword_results = keyword_search(
        bm25,
        documents,
        query
    )

    print(
        "Keyword results:",
        len(keyword_results)
    )

    # Combine using RRF
    fused_results = reciprocal_rank_fusion(
        semantic_results,
        keyword_results
    )

    document_lookup = {
        document["id"]: document
        for document in documents
    }

    final_results = []

    for chunk_id, score in fused_results[:top_k]:

        document = document_lookup.get(chunk_id)

        if document is None:
            continue

        final_results.append({
            "chunk_id": chunk_id,
            "text": document["text"],
            "metadata": document["metadata"],
            "rrf_score": score
        })

    return final_results


# ==============================================
# 9. DISPLAY RETRIEVED RESULTS
# ==============================================

def display_results(results):

    print("\n" + "=" * 60)
    print("RAG-CyberIntel - HYBRID RETRIEVAL RESULTS")
    print("=" * 60)

    if not results:
        print("No relevant documents found.")
        return

    for index, result in enumerate(
        results,
        start=1
    ):

        metadata = result["metadata"]

        print(f"\nRESULT {index}")
        print("-" * 60)

        print("Chunk ID:", result["chunk_id"])

        print(
            "Document:",
            metadata.get("filename", "Unknown")
        )

        print(
            "Page:",
            metadata.get("page_number", "Unknown")
        )

        print(
            "Chunk index:",
            metadata.get("chunk_index", "Unknown")
        )

        print(
            "RRF score:",
            round(result["rrf_score"], 6)
        )

        print("\nRetrieved text:")
        print(result["text"][:700])

    print("\n" + "=" * 60)


# ==============================================
# 10. MAIN EXECUTION
# ==============================================

def main():

    print("\nRAG-CyberIntel - MODULE 4")
    print("Hybrid RAG Retrieval System")
    print("-" * 60)

    try:

        collection = connect_database()

        documents = load_documents(
            collection
        )

        bm25 = initialize_bm25(
            documents
        )

        print("\nHybrid retrieval system ready.")

        while True:

            query = input(
                "\nEnter cybersecurity query "
                "(type exit to stop): "
            ).strip()

            if query.lower() in ("exit", "quit"):
                print("Retrieval system stopped.")
                break

            if not query:
                print("Please enter a valid query.")
                continue

            results = hybrid_retrieve(
                query,
                collection,
                documents,
                bm25
            )

            display_results(results)

    except Exception as error:

        print("\nMODULE 4 ERROR:")
        print(error)


if __name__ == "__main__":
    main()
