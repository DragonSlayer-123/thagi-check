import pytest

from app.scoring import MODEL_CAP, advice_for, clamp, fuse, verdict_for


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


def test_the_model_alone_can_only_reach_suspicious():
    assert fuse(0.0, None, 1.0) == MODEL_CAP
    assert verdict_for(fuse(0.0, None, 0.98)) == "suspicious"


def test_the_model_and_another_engine_agreeing_reach_likely_scam():
    assert verdict_for(fuse(0.35, None, 0.95)) == "likely_scam"
    assert verdict_for(fuse(0.0, 0.40, 0.95)) == "likely_scam"


def test_a_weak_model_score_changes_nothing():
    assert fuse(0.35, None, 0.39) == 0.35
    assert fuse(0.55, 0.2, None) == 0.55


@pytest.mark.parametrize("rules", [0.0, 0.15, 0.35, 0.55, 0.7, 0.93, 1.0])
def test_fusion_never_lowers_and_never_leaves_the_range(rules):
    previous = rules
    for llm in (None, 0.0, 0.2, 0.4, 0.65, 0.98, 1.0):
        score = fuse(rules, None, llm)
        assert rules <= score <= 1.0
        if llm is not None:
            assert score >= previous
            previous = score
