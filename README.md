# RAG-CyberIntel — Complete Integrated Project

**Project title:** An Intelligent Cybersecurity Threat Intelligence Framework Using Retrieval-Augmented Generation (RAG-CyberIntel)

This package combines the core RAG-CyberIntel pipeline from the original project archive with the Streamlit dashboard, PDF research chatbot, and Module 12 final documentation utility from the PDF Chatbot archive.

## What's included

- PDF extraction and preprocessing modules (`ingestion/`)
- Text chunking and Ollama embedding generation with ChromaDB (`ingestion/`)
- Semantic + BM25 hybrid retrieval (`retrieval/`)
- Evidence-grounded local Qwen report generation (`generation/report_generator.py`)
- PDF question-answering chatbot (`generation/qa_chatbot.py`)
- IOC extraction (`ioc/`)
- MITRE ATT&CK mapping (`mitre/`)
- Evidence and prompt-injection validation (`validation/`)
- Risk assessment (`risk/`)
- Streamlit dashboard with chatbot page and existing analysis-output views (`app.py`)
- Module 12 final documentation builder (`evaluation/module12_final_report.py`)
- Existing sample PDFs, processed JSON/chunks, output examples, and ChromaDB data from the supplied archives

## Requirements

- Windows 10/11
- Python 3.12 (recommended; tested installation workflow used Python 3.12.10)
- Ollama for local inference
- Ollama models: `qwen2.5:3b` and `nomic-embed-text`

## Setup (PowerShell)

Open PowerShell in this project folder:

```powershell
py -3.12 -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip setuptools wheel
python -m pip install -r requirements.txt
```

If the execution policy is already allowing activation, the `Set-ExecutionPolicy` command can be skipped. Keep `(.venv)` active for all following commands.

## Ollama setup

Install Ollama separately, then run:

```powershell
ollama pull qwen2.5:3b
ollama pull nomic-embed-text
ollama list
```

Ollama normally runs as a background service on `http://localhost:11434`. If it is already running, do not start a second `ollama serve` process.

## Run the Streamlit dashboard and chatbot

From the folder containing `app.py`:

```powershell
python -m streamlit run app.py
```

Open the local URL printed by Streamlit (normally `http://localhost:8501`). Select **PDF Research Chatbot** from the sidebar to ask questions over the currently indexed ChromaDB collection.

## Pipeline execution order

Run modules from the project root, using the module entry point shown by each file:

1. `python -m ingestion.pdf_extractor` — extract text from PDFs (check the module's expected input path).
2. `python -m ingestion.chunker` — create `data/processed/chunks.jsonl`.
3. `python -m ingestion.embedder` — create/update the ChromaDB collection.
4. `python -m retrieval.hybrid_retriever` — interactive retrieval test.
5. `python -m generation.report_generator` — generate an evidence-based threat report (check its CLI prompts).
6. Run `ioc/ioc_extractor.py`, `mitre/mitre_mapper.py`, `validation/security_validator.py`, and `risk/risk_assessor.py` according to their module entry points / configured inputs.
7. `python -m streamlit run app.py` — dashboard and PDF chatbot.
8. `python -m evaluation.module12_final_report` — assemble the final documentation summary from available outputs.

Some modules are standalone scripts rather than importable `-m` modules. If a command above does not match a module's actual entry point, run the corresponding file directly from the project root, for example `python ioc/ioc_extractor.py`.

## Important notes

- The included `data/vector_db/` is the database snapshot from the supplied project. It may be reused if compatible with the installed ChromaDB version. If ChromaDB reports a schema/version error, back up that folder and rebuild it by running the chunking and embedding steps; do not delete it before making a backup.
- The chatbot answers from documents already indexed in ChromaDB. The dashboard's chatbot page does not itself provide a new PDF-upload-and-index workflow; use the ingestion modules to add/index new PDFs.
- Existing output reports and JSON/CSV files are sample artifacts from the supplied archives. Re-run the pipeline before treating them as current experimental results.
- Do not commit `.venv`, secrets, or private PDFs to public source control.
