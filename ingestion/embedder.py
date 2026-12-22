
import json
import sys
from pathlib import Path

import chromadb
import ollama
from tqdm import tqdm


# ==========================================
# RAG-CyberIntel - MODULE 3
# Embeddings and Vector Database
# ==========================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

INPUT_FILE = PROJECT_ROOT / "data" / "processed" / "chunks.jsonl"

VECTOR_DB_DIR = PROJECT_ROOT / "data" / "vector_db"

COLLECTION_NAME = "cyberintel_documents"

EMBEDDING_MODEL = "nomic-embed-text"

BATCH_SIZE = 16


# ==========================================
# 1. LOAD CHUNKS FROM JSONL
# ==========================================

def load_chunks():

    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Chunk file not found: {INPUT_FILE}\n"
            "Run Module 2 first to generate chunks.jsonl."
        )

    chunks = []

    with open(INPUT_FILE, "r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSONL at line {line_number}: {error}"
                )

            if not isinstance(record, dict):
                raise ValueError(
                    f"Line {line_number} must contain a JSON object."
                )

            text = record.get("text", "").strip()

            if not text:
                continue

            chunk_id = record.get("chunk_id")

            if chunk_id is None:
                raise ValueError(
                    f"Missing chunk_id at line {line_number}"
                )

            chunks.append({
                "id": str(chunk_id),
                "text": text,
                "metadata": {
                    key: value
                    for key, value in record.items()
                    if key not in ("text", "chunk_id")
                    and isinstance(value, (str, int, float, bool))
                }
            })

    if not chunks:
        raise ValueError("No valid text chunks found.")

    ids = [chunk["id"] for chunk in chunks]

    if len(ids) != len(set(ids)):
        raise ValueError(
            "Duplicate chunk_id values found in chunks.jsonl."
        )

    print(f"\nLoaded chunks: {len(chunks)}")

    return chunks


# ==========================================
# 2. CONNECT TO LOCAL OLLAMA
# ==========================================

def initialize_ollama():

    try:

        response = ollama.embed(
            model=EMBEDDING_MODEL,
            input="Cybersecurity threat intelligence test"
        )

        if not response.embeddings:
            raise RuntimeError("Empty embedding response.")

        dimension = len(response.embeddings[0])

        print("\nOllama connection successful.")
        print(f"Embedding model: {EMBEDDING_MODEL}")
        print(f"Embedding dimensions: {dimension}")

        return dimension

    except Exception as error:

        raise RuntimeError(
            "Unable to connect to Ollama.\n"
            "Check that Ollama is running and that "
            f"'{EMBEDDING_MODEL}' is installed.\n"
            f"Original error: {error}"
        )


# ==========================================
# 3. INITIALIZE CHROMADB
# ==========================================

def initialize_database():

    VECTOR_DB_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    client = chromadb.PersistentClient(
        path=str(VECTOR_DB_DIR)
    )

    collection = client.get_or_create_collection(
        name=COLLECTION_NAME,
        metadata={
            "description": "RAG-CyberIntel cybersecurity documents",
            "hnsw:space": "cosine"
        }
    )

    print("\nChromaDB initialized.")
    print(f"Collection: {COLLECTION_NAME}")
    print(f"Database: {VECTOR_DB_DIR}")

    return collection


# ==========================================
# 4. GENERATE EMBEDDINGS
# ==========================================

def generate_embeddings(chunks, collection, dimension):

    total = len(chunks)

    print("\nStarting embedding generation...")

    for start in tqdm(
        range(0, total, BATCH_SIZE),
        desc="Generating embeddings"
    ):

        batch = chunks[start:start + BATCH_SIZE]

        documents = [
            "search_document: " + item["text"]
            for item in batch
        ]

        response = ollama.embed(
            model=EMBEDDING_MODEL,
            input=documents
        )

        embeddings = response.embeddings

        if len(embeddings) != len(batch):
            raise RuntimeError(
                "Embedding count does not match batch size."
            )

        for vector in embeddings:
            if len(vector) != dimension:
                raise RuntimeError(
                    "Inconsistent embedding dimensions."
                )

        ids = [item["id"] for item in batch]

        texts = [item["text"] for item in batch]

        metadatas = [item["metadata"] for item in batch]

        # Upsert prevents duplicate records when rerunning.
        collection.upsert(
            ids=ids,
            documents=texts,
            embeddings=embeddings,
            metadatas=metadatas
        )

    print("\nEmbedding generation completed.")


# ==========================================
# 5. DISPLAY DATABASE INFORMATION
# ==========================================

def display_database_info(collection, dimension):

    print("\n" + "=" * 50)
    print("RAG-CyberIntel - VECTOR DATABASE REPORT")
    print("=" * 50)

    print(f"Collection name : {COLLECTION_NAME}")
    print(f"Embedding model : {EMBEDDING_MODEL}")
    print(f"Vector dimension: {dimension}")
    print(f"Stored chunks   : {collection.count()}")
    print(f"Database path   : {VECTOR_DB_DIR}")

    print("=" * 50)


# ==========================================
# 6. MAIN EXECUTION
# ==========================================

def main():

    print("\nRAG-CyberIntel - MODULE 3")
    print("Embeddings and Vector Database")
    print("-" * 50)

    try:

        chunks = load_chunks()

        dimension = initialize_ollama()

        collection = initialize_database()

        generate_embeddings(
            chunks,
            collection,
            dimension
        )

        display_database_info(
            collection,
            dimension
        )

    except Exception as error:

        print("\nMODULE 3 ERROR:")
        print(error)

        sys.exit(1)


if __name__ == "__main__":
    main()
