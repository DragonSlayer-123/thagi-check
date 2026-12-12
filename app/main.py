"""Thagi Check API.

Run it from the project folder with:

    uvicorn app.main:app --reload

Then open http://127.0.0.1:8000 for the simple test page, or
http://127.0.0.1:8000/docs for the automatic API page.

Status (Dec 12): the link checker works. The rule engine (Dec 13) and the LLM
judge (Dec 15-16) are not built yet, so a message without a link always comes
back as "no red flags found" and the result says so. Real score fusion comes on
Dec 17; until then the score is simply the riskiest engine that ran.
"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse

from app.normalize import normalize
from app.schemas import AnalyzeRequest, AnalyzeResponse, Engines, UrlFinding
from app.scoring import SUSPICIOUS_THRESHOLD, advice_for, verdict_for
from app.urlcheck import check_urls, url_engine_score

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

    link_findings = check_urls(cleaned.urls)
    url_score = url_engine_score(link_findings)
    engines = Engines(url=url_score)

    # Interim fusion: the riskiest engine that ran. Replaced on Dec 17.
    ran = [value for value in (engines.rules, engines.url, engines.llm) if value is not None]
    score = max(ran) if ran else 0.0
    verdict = verdict_for(score)

    reasons: list[str] = []
    for finding in link_findings:
        if finding.score >= SUSPICIOUS_THRESHOLD:
            reasons.extend(finding.reasons)

    return AnalyzeResponse(
        verdict=verdict,
        score=score,
        scam_type="none",
        reasons=reasons,
        urls=[UrlFinding(url=f.url, flags=f.flags) for f in link_findings],
        advice=advice_for(verdict),
        engines=engines,
        language=cleaned.language,
        notes=[
            "PLACEHOLDER RESULT: only the link checker is built so far. The text of the "
            "message is not analysed yet, so a message without a link always shows "
            "'no red flags found', whatever it says.",
        ],
    )


@app.get("/", include_in_schema=False)
def home():
    page = WEB_DIR / "index.html"
    if page.exists():
        return FileResponse(page)
    return JSONResponse({"message": "Thagi Check API is running. See /docs."})
