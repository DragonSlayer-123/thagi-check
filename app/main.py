"""Thagi Check API.

Run it from the project folder with:

    uvicorn app.main:app --reload

Then open http://127.0.0.1:8000 for the simple test page, or
http://127.0.0.1:8000/docs for the automatic API page.

Status (Dec 11): the detection engines (rules, link checker, LLM) are not built
yet. /analyze cleans the text, finds the language and links, and returns a
placeholder result that says so. It must not be read as a real verdict.
"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse

from app.normalize import normalize
from app.schemas import AnalyzeRequest, AnalyzeResponse, Engines, UrlFinding
from app.scoring import advice_for, verdict_for

WEB_DIR = Path(__file__).resolve().parent.parent / "web"

app = FastAPI(
    title="Thagi Check",
    version="0.1.0",
    description="Scam detector for Nepali, Romanized Nepali and English messages.",
)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze(request: AnalyzeRequest) -> AnalyzeResponse:
    cleaned = normalize(request.text)

    # Placeholder until the engines exist (rules: Dec 13, links: Dec 12, LLM: Dec 15-16).
    score = 0.0
    verdict = verdict_for(score)

    return AnalyzeResponse(
        verdict=verdict,
        score=score,
        scam_type="none",
        reasons=[],
        urls=[UrlFinding(url=url) for url in cleaned.urls],
        advice=advice_for(verdict),
        engines=Engines(),
        language=cleaned.language,
        notes=[
            "PLACEHOLDER RESULT: the detection engines are not built yet, "
            "so this verdict means nothing.",
        ],
    )


@app.get("/", include_in_schema=False)
def home():
    page = WEB_DIR / "index.html"
    if page.exists():
        return FileResponse(page)
    return JSONResponse({"message": "Thagi Check API is running. See /docs."})
