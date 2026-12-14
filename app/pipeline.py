"""The whole check in one function, shared by the API and the evaluation script.

Having one place that turns text into a result means the accuracy numbers we
report are the numbers the real app gives.

The rules, the link checker and the local AI judge (app/llm.py) each give a
score, and app/scoring.fuse combines them. The AI judge can raise a verdict but
can never lower one, and cannot reach "likely_scam" on its own.
"""
from __future__ import annotations

from typing import Callable, Optional

from app import llm
from app.nepali import to_nepali
from app.normalize import normalize
from app.rules import analyze_rules
from app.schemas import AnalyzeResponse, Engines, UrlFinding
from app.scoring import SUSPICIOUS_THRESHOLD, advice_for, fuse, verdict_for
from app.urlcheck import check_urls, url_engine_score

MAX_REASONS = 6
AI_ONLY_NOTE = ("The pattern rules and link checker found nothing, so this rests on the AI model alone. "
                "Its reasons can be wrong.")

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

    score = fuse(engines.rules, engines.url, engines.llm)
    verdict = verdict_for(score)

    reasons = list(rules.reasons)
    for finding in link_findings:
        if finding.score >= SUSPICIOUS_THRESHOLD:
            reasons.extend(finding.reasons)
    if ai is not None and ai.score >= SUSPICIOUS_THRESHOLD:
        if not engines.rules and not engines.url:
            reasons.append(AI_ONLY_NOTE)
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

    reasons = list(dict.fromkeys(reasons))[:MAX_REASONS]   # two links can give the same reason
    advice = advice_for(verdict)
    return AnalyzeResponse(
        verdict=verdict,
        score=score,
        scam_type=scam_type,
        reasons=reasons,
        reasons_ne=[to_nepali(reason) for reason in reasons],
        urls=[UrlFinding(url=f.url, flags=f.flags) for f in link_findings],
        advice=advice,
        advice_ne=[to_nepali(line) for line in advice],
        engines=engines,
        language=cleaned.language,
        notes=[note],
    )
