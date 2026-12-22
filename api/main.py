from pathlib import Path
from datetime import datetime
import json
import pandas as pd
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / 'outputs'
app = FastAPI(title='RAG-CyberIntel API', version='1.0.0')
app.add_middleware(CORSMiddleware, allow_origins=['http://localhost:5173','http://127.0.0.1:5173'], allow_credentials=True, allow_methods=['*'], allow_headers=['*'])
_chat_resources = None

def read_json(path):
    try:
        return json.loads(path.read_text(encoding='utf-8')) if path.exists() else None
    except Exception:
        return None

def read_csv(path):
    try:
        return pd.read_csv(path).replace({float('nan'): None}).to_dict(orient='records') if path.exists() else []
    except Exception:
        return []

def nested(data, keys):
    if isinstance(data, dict):
        for k, v in data.items():
            if k.lower() in keys: return v
        for v in data.values():
            found = nested(v, keys)
            if found is not None: return found
    elif isinstance(data, list):
        for v in data:
            found = nested(v, keys)
            if found is not None: return found
    return None

@app.get('/api/health')
def health():
    return {'status': 'ok', 'project': 'RAG-CyberIntel'}

@app.get('/api/dashboard')
def dashboard():
    risk = read_json(OUT/'risk'/'risk_assessment.json')
    validation = read_json(OUT/'validation'/'evidence_validation_report.json')
    mitre = read_json(OUT/'mitre'/'mitre_attack_mapping.json')
    risk_rows = read_csv(OUT/'risk'/'risk_assessment.csv')
    mitre_rows = read_csv(OUT/'mitre'/'mitre_attack_mapping.csv')
    reports = sorted((OUT/'reports').glob('threat_report_*.md'), key=lambda p:p.stat().st_mtime, reverse=True) if (OUT/'reports').exists() else []
    ioc_rows = read_csv(OUT/'iocs'/'extracted_iocs.csv')
    return {
      'risk_score': nested(risk, {'overall_risk_score','overall_score','risk_score','score'}),
      'risk_level': nested(risk, {'overall_risk_level','overall_level','risk_level','severity'}),
      'validation_status': nested(validation, {'overall_status','status','validation_status'}),
      'citation_coverage': nested(validation, {'citation_coverage','coverage','coverage_percentage'}),
      'mitre_count': len(mitre_rows), 'ioc_count': len(ioc_rows), 'report_count': len(reports),
      'risk': risk, 'risk_rows': risk_rows, 'validation': validation, 'mitre': mitre,
      'mitre_rows': mitre_rows, 'ioc_rows': ioc_rows,
      'reports': [{'name':p.name, 'modified':datetime.fromtimestamp(p.stat().st_mtime).isoformat()} for p in reports]
    }

@app.get('/api/reports')
def reports():
    folder = OUT/'reports'
    files = sorted(folder.glob('threat_report_*.md'), key=lambda p:p.stat().st_mtime, reverse=True) if folder.exists() else []
    return [{'name':p.name, 'content':p.read_text(encoding='utf-8')} for p in files]

class Question(BaseModel):
    question: str
    history: list[dict] = []

@app.get('/api/chat/info')
def chat_info():
    try:
        global _chat_resources
        if _chat_resources is None:
            from generation.qa_chatbot import initialize_chatbot, TOP_K, LLM_MODEL
            collection, documents, bm25 = initialize_chatbot()
            _chat_resources = (collection, documents, bm25)
        collection, documents, _ = _chat_resources
        pdfs = sorted({str(x.get('metadata',{}).get('filename','Unknown PDF')) for x in documents})
        from generation.qa_chatbot import TOP_K, LLM_MODEL
        return {'indexed_pdfs':pdfs, 'pdf_count':len(pdfs), 'chunks':len(documents), 'top_k':TOP_K, 'model':LLM_MODEL}
    except Exception as e:
        raise HTTPException(503, f'Chatbot initialization failed: {e}')

@app.post('/api/chat')
def chat(payload: Question):
    global _chat_resources
    if not payload.question.strip(): raise HTTPException(400, 'Question cannot be empty')
    try:
        if _chat_resources is None:
            from generation.qa_chatbot import initialize_chatbot
            _chat_resources = initialize_chatbot()
        from generation.qa_chatbot import answer_question
        result = answer_question(payload.question, *_chat_resources, history=payload.history[-4:])
        return result
    except Exception as e:
        raise HTTPException(500, f'Unable to answer question: {e}')

from api.documents import router as documents_router
app.include_router(documents_router)
