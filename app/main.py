"""Thagi Check API.

Run it from the project folder with:

    uvicorn app.main:app --reload

Then open http://127.0.0.1:8000 for the web page, or
http://127.0.0.1:8000/docs for the automatic API page.

The checking itself lives in app/pipeline.py so the evaluation script uses
exactly the same code.
"""
from __future__ import annotations

import threading
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app import llm
from app.pipeline import analyze as run_analysis
from app.schemas import AnalyzeRequest, AnalyzeResponse

WEB_DIR = Path(__file__).resolve().parent.parent / "web"

@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Load the AI model in the background so the first real message is not slow.
    threading.Thread(target=llm.warm_up, daemon=True).start()
    yield


app = FastAPI(
    lifespan=lifespan,
    title="Thagi Check",
    version="0.1.0",
    description="Scam detector for Nepali, Romanized Nepali and English messages.",
)


# The page's stylesheet, script, translations and fonts.
app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/status")
def status() -> dict:
    """Is the local AI judge ready? The web page can use this to show a small notice."""
    return {"llm": llm.status()}


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze(request: AnalyzeRequest) -> AnalyzeResponse:
    return run_analysis(request.text)


@app.get("/", include_in_schema=False)
def home():
    page = WEB_DIR / "index.html"
    if page.exists():
        return FileResponse(page)
    return JSONResponse({"message": "Thagi Check API is running. See /docs."})
