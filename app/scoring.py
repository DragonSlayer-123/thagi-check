"""Turns a risk score into a verdict and gives safe, general advice.

The thresholds are starting values. Tune them on the dev set only, never on the
locked test set.
"""
from __future__ import annotations

LIKELY_SCAM_THRESHOLD = 0.70
SUSPICIOUS_THRESHOLD = 0.40


def clamp(score: float) -> float:
    """Keep a score inside 0.0 to 1.0."""
    return max(0.0, min(1.0, float(score)))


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
