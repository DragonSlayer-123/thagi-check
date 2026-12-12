"""The whole check in one function, shared by the API and the evaluation script.

Having one place that turns text into a result means the accuracy numbers we
report are the numbers the real app gives.

Status (Dec 15): rules, the link checker and the local AI judge (app/llm.py)
all run. Real score fusion comes on Dec 17. Until then the message score is
simply the riskiest engine that ran, which means the AI judge can raise a
verdict but can never lower one. Keep that property when fusion is written:
a scam message can try to talk the model into answering "not a scam".
"""
from __future__ import annotations

from typing import Callable, Optional

from app import llm
from app.normalize import normalize
from app.rules import analyze_rules
from app.schemas import AnalyzeResponse, Engines, UrlFinding
from app.scoring import SUSPICIOUS_THRESHOLD, advice_for, verdict_for
from app.urlcheck import check_urls, url_engine_score

MAX_REASONS = 6

Judge = Callable[[str], Optional[llm.LlmResult]]
_USE_DEFAULT_JUDGE: Judge = llm.judge  # reads THAGI_LLM / THAGI_LLM_MODEL / OLLAMA_HOST each call


def analyze(text: str, judge: Optional[Judge] = _USE_DEFAULT_JUDGE) -> AnalyzeResponse:
    """Check one message. Pass judge=None to skip the AI judge (rules and links only)."""
    cleaned = normalize(text)

    rules = analyze_rules(cleaned)
    link_findings = check_urls(cleaned.urls)
    ai = judge(text) if judge is not None else None
    engines = Engines(
        rules=rules.score,
        url=url_engine_score(link_findings),
        llm=ai.score if ai is not None else None,
    )

    # Interim fusion: the riskiest engine that ran. Replaced on Dec 17.
    ran = [value for value in (engines.rules, engines.url, engines.llm) if value is not None]
    score = max(ran) if ran else 0.0
    verdict = verdict_for(score)

    reasons = list(rules.reasons)
    for finding in link_findings:
        if finding.score >= SUSPICIOUS_THRESHOLD:
            reasons.extend(finding.reasons)
    if ai is not None and ai.score >= SUSPICIOUS_THRESHOLD:
        reasons.extend(f"AI note: {reason}" for reason in ai.reasons)

    if ai is not None:
        note = f"Checked by the rules, the link checker and the local AI model {ai.model}. Treat it as a guide, not proof."
    else:
        note = ("PARTIAL RESULT: the local AI judge was not used (Ollama is not running, the model is not "
                "installed, or it is turned off), so this verdict comes from rules and links only and is a rough guide.")

    if verdict == "no_red_flags":
        scam_type = "none"
        reasons = []
    else:
        scam_type = rules.scam_type
        if scam_type is None and ai is not None and ai.score >= SUSPICIOUS_THRESHOLD and ai.scam_type != "none":
            scam_type = ai.scam_type
        scam_type = scam_type or "other"

    return AnalyzeResponse(
        verdict=verdict,
        score=score,
        scam_type=scam_type,
        reasons=reasons[:MAX_REASONS],
        urls=[UrlFinding(url=f.url, flags=f.flags) for f in link_findings],
        advice=advice_for(verdict),
        engines=engines,
        language=cleaned.language,
        notes=[note],
    )
