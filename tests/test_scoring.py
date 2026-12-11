import pytest

from app.scoring import advice_for, clamp, verdict_for


@pytest.mark.parametrize(
    "score, expected",
    [
        (0.0, "no_red_flags"),
        (0.39, "no_red_flags"),
        (0.40, "suspicious"),
        (0.69, "suspicious"),
        (0.70, "likely_scam"),
        (1.0, "likely_scam"),
    ],
)
def test_verdict_thresholds(score, expected):
    assert verdict_for(score) == expected


def test_scores_outside_range_are_clamped():
    assert clamp(-3) == 0.0
    assert clamp(7) == 1.0
    assert verdict_for(5) == "likely_scam"
    assert verdict_for(-5) == "no_red_flags"


def test_no_red_flags_advice_never_claims_safety():
    text = " ".join(advice_for("no_red_flags")).lower()
    assert "does not prove the message is safe" in text
    # Apart from that disclaimer, no line may call the message safe.
    remaining = text.replace("does not prove the message is safe", "")
    for phrase in ("is safe", "are safe", "looks safe", "totally safe"):
        assert phrase not in remaining


def test_every_verdict_includes_otp_advice():
    for verdict in ("likely_scam", "suspicious", "no_red_flags"):
        assert any("OTP" in line for line in advice_for(verdict))
