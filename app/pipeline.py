"""The whole check in one function, shared by the API and the evaluation script.

Having one place that turns text into a result means the accuracy numbers we
report are the numbers the real app gives.

Status (Dec 13): rules v1 and the link checker run. The local LLM judge comes
on Dec 15-16 and real score fusion on Dec 17. Until then the message score is
simply the riskiest engine that ran.
"""
from __future__ import annotations

from app.normalize import normalize
from app.rules import analyze_rules
from app.schemas import AnalyzeResponse, Engines, UrlFinding
from app.scoring import SUSPICIOUS_THRESHOLD, advice_for, verdict_for
from app.urlcheck import check_urls, url_engine_score

MAX_REASONS = 6


def analyze(text: str) -> AnalyzeResponse:
    cleaned = normalize(text)

    rules = analyze_rules(cleaned)
    link_findings = check_urls(cleaned.urls)
    engines = Engines(rules=rules.score, url=url_engine_score(link_findings))

    # Interim fusion: the riskiest engine that ran. Replaced on Dec 17.
    ran = [value for value in (engines.rules, engines.url, engines.llm) if value is not None]
    score = max(ran) if ran else 0.0
    verdict = verdict_for(score)

    reasons = list(rules.reasons)
    for finding in link_findings:
        if finding.score >= SUSPICIOUS_THRESHOLD:
            reasons.extend(finding.reasons)

    if verdict == "no_red_flags":
        scam_type = "none"
        reasons = []
    else:
        scam_type = rules.scam_type or "other"

    return AnalyzeResponse(
        verdict=verdict,
        score=score,
        scam_type=scam_type,
        reasons=reasons[:MAX_REASONS],
        urls=[UrlFinding(url=f.url, flags=f.flags) for f in link_findings],
        advice=advice_for(verdict),
        engines=engines,
        language=cleaned.language,
        notes=[
            "PARTIAL RESULT: the AI judge is not built yet and the rules are a first version (v1), "
            "so this verdict is a rough guide only.",
        ],
    )
