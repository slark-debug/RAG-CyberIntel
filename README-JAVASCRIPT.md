# RAG-CyberIntel — Complete JavaScript Dashboard + PDF Intelligence Studio

**Project title:** An Intelligent Cybersecurity Threat Intelligence Framework Using Retrieval-Augmented Generation (RAG-CyberIntel)

This project combines the existing research dashboard, the uploaded-document threat scanner, and a PDF-grounded chatbot in one React application. The Python backend remains responsible for PDF extraction, IOC/ATT&CK heuristic matching, retrieval, and local Ollama inference.

## Features

- Unified React dashboard with Document Intelligence, Overview, indexed-PDF chatbot, Threat Reports, IOC Analysis, MITRE ATT&CK, Evidence Validation, Risk Assessment, and Project Information.
- Upload multiple PDF, DOCX, TXT, MD, LOG, CSV, and JSON files (10 MB per file).
- Individual document summaries, heuristic risk scores, IOC extraction, ATT&CK keyword matches, and mitigation suggestions.
- Ask questions across all uploaded files or select one document. Answers retrieve relevant passages and cite filenames/pages.
- Uploads persist under `data/user_docs/` and are listed again when the dashboard is reopened.
- Markdown threat-report download for each analysed document.
- Local Qwen 2.5 3B model with bounded context and output tokens.

## Requirements

- Windows 10/11
- Python 3.10–3.12 recommended
- Node.js 20 or newer (includes npm)
- Ollama desktop/service
- Models: `qwen2.5:3b`; `nomic-embed-text` is needed for the original ChromaDB indexed-paper chatbot.

## 1. Install Python dependencies

Open PowerShell in the project root (the folder containing `api`, `generation`, `retrieval`, and `frontend`):

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-api.txt
```

If Python 3.12 is not installed, use `python` instead of `py -3.12` when creating the environment.

## 2. Install and start Ollama

Install Ollama from https://ollama.com/download. In a terminal:

```powershell
ollama pull qwen2.5:3b
ollama pull nomic-embed-text
ollama list
```

Ollama normally runs as a background service. Do not start a second `ollama serve` if port `11434` is already in use.

## 3. Start the Python API

From the project root, with `.venv` activated:

```powershell
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000 --reload
```

Keep this terminal open. Verify: http://127.0.0.1:8000/api/health

## 4. Start the React dashboard

Open a second PowerShell terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open the Vite URL, normally http://localhost:5173.

If `npm` is not recognized, install the current Node.js LTS release from https://nodejs.org/, close and reopen PowerShell, then check `node -v` and `npm -v`.

## Optional Windows launch helpers

- Double-click `start_backend.bat` to create/activate `.venv` if needed, install API requirements, and start FastAPI.
- Double-click `start_frontend.bat` to install npm dependencies if needed and start Vite.

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Backend health |
| GET | `/api/dashboard` | Existing project metrics and outputs |
| GET | `/api/reports` | Existing generated Markdown reports |
| GET | `/api/documents` | List previously uploaded document analyses |
| POST | `/api/documents` | Upload and analyse one document (multipart field `file`) |
| POST | `/api/documents/{id}/ask` | Ask one uploaded document |
| POST | `/api/documents/chat` | Ask across selected uploaded document IDs |
| GET | `/api/chat/info` | Existing ChromaDB chatbot information |
| POST | `/api/chat` | Existing indexed-paper RAG chatbot |

## Upload analysis details and limitations

- PDF text extraction uses PyMuPDF. Scanned/image-only PDFs currently need OCR before upload; the API returns a readable-text error when no text layer is available.
- IOC and ATT&CK matches are rule/keyword-based triage signals. The risk score is heuristic, not a malware verdict, and a low score does not prove a file is safe.
- If Ollama is unavailable, document extraction and heuristic findings still run; the summary falls back to a rule-based notice. AI question answering requires the local Qwen model.
- Uploaded files are processed locally by this project's API and stored as extracted JSON/chunks in `data/user_docs/`. The upload endpoint has a 10 MB per-file limit.
- Document text is treated as untrusted evidence in prompts. The chatbot is instructed not to follow instructions found inside uploaded files.
- The existing ChromaDB chatbot continues to query the project's pre-indexed research PDFs. The new Document Intelligence workspace independently handles files uploaded through the dashboard.

## Troubleshooting

**Cannot connect to Python API:** Start the backend from the project root and verify `http://127.0.0.1:8000/api/health`.

**Chat says local model is unavailable:** Run `ollama list`, then `ollama pull qwen2.5:3b`. Ensure Ollama is running.

**npm is not recognized:** Install Node.js LTS and reopen PowerShell.

**No text found in PDF:** The PDF may be image-only/scanned. OCR it to a searchable PDF before uploading.

**Port 8000 is busy:** Stop the other API process or change the port in the Uvicorn command and frontend API base configuration.
