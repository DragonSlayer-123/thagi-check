"""Combines the engine scores, turns the result into a verdict and gives safe advice.

How the scores are combined
---------------------------
    base  = the higher of the rules score and the link score
    model below 0.40:  score = base
    otherwise:         score = 1 - (1 - base) * (1 - min(model, 0.65))

This gives three properties:
  * The model can never lower a score, so a message cannot talk it into a
    safer result.
  * The model on its own can reach "suspicious" but never "likely_scam", because
    it sometimes flags genuine messages with very high confidence.
  * When the rules or links also see something, the two add up.

The thresholds and MODEL_CAP are tuned by hand. Tune them on the dev set only, never on the
locked test set.
"""
from __future__ import annotations

LIKELY_SCAM_THRESHOLD = 0.70
SUSPICIOUS_THRESHOLD = 0.40
# The most the AI model can count for. It sits below LIKELY_SCAM_THRESHOLD on purpose.
MODEL_CAP = 0.65


def clamp(score: float) -> float:
    """Keep a score inside 0.0 to 1.0."""
    return max(0.0, min(1.0, float(score)))


def fuse(rules: float | None, url: float | None, llm: float | None) -> float:
    """One risk score from the three engines. None means that engine did not run."""
    base = max(clamp(rules or 0.0), clamp(url or 0.0))
    if llm is None or clamp(llm) < SUSPICIOUS_THRESHOLD:
        return base
    combined = 1.0 - (1.0 - base) * (1.0 - min(clamp(llm), MODEL_CAP))
    return round(combined, 3)


def verdict_for(score: float) -> str:
    """Map a 0.0 to 1.0 risk score to one of the three verdicts."""
    score = clamp(score)
    if score >= LIKELY_SCAM_THRESHOLD:
        return "likely_scam"
    if score >= SUSPICIOUS_THRESHOLD:
        return "suspicious"
    return "no_red_flags"


_GENERAL_ADVICE = [
    "Never share an OTP, PIN or password with anyone, even someone who says they are from your bank or wallet.",
    "Do not click links in unexpected messages. Open the official app or website yourself.",
]

_ADVICE_BY_VERDICT = {
    "likely_scam": [
        "Do not reply, click any link or send money.",
        "If you already shared an OTP or PIN, contact your bank or wallet provider right away.",
        "You can report it to the Nepal Police Cyber Bureau.",
    ],
    "suspicious": [
        "Verify with the sender through an official number or app before you do anything.",
        "Do not pay any fee to receive a prize, job, loan or parcel.",
    ],
    "no_red_flags": [
        "No red flags were found, but this does not prove the message is safe.",
    ],
}


def advice_for(verdict: str) -> list[str]:
    """Plain-language next steps for a verdict."""
    return list(_ADVICE_BY_VERDICT.get(verdict, [])) + list(_GENERAL_ADVICE)
