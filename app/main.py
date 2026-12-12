"""Thagi Check API.

Run it from the project folder with:

    uvicorn app.main:app --reload

Then open http://127.0.0.1:8000 for the simple test page, or
http://127.0.0.1:8000/docs for the automatic API page.

The checking itself lives in app/pipeline.py so the evaluation script uses
exactly the same code.
"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse

from app.pipeline import analyze as run_analysis
from app.schemas import AnalyzeRequest, AnalyzeResponse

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
    return run_analysis(request.text)


@app.get("/", include_in_schema=False)
def home():
    page = WEB_DIR / "index.html"
    if page.exists():
        return FileResponse(page)
    return JSONResponse({"message": "Thagi Check API is running. See /docs."})
