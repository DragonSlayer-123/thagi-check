import re

from app.nepali import to_nepali
from app.pipeline import AI_ONLY_NOTE, analyze
from app.rules import RULES
from app.scoring import advice_for
from app.urlcheck import WEIGHTS, check_url

DEVANAGARI = re.compile(r"[ऀ-ॿ]")

# Together these links raise every flag the link checker has.
LINKS = [
    "http://esewa.com.np@evil.example.com/login",
    "http://192.168.10.5/app.apk",
    "https://xn--esew-9na.com",
    "https://bit.ly/abc",
    "https://esewa-kyc-verify-now-today.top",
    "https://esewe-pay.com",
    "https://randomsite.com/khalti/claim",
    "https://my-page.netlify.app/verify",
]


def assert_translated(sentence: str) -> None:
    translated = to_nepali(sentence)
    assert translated != sentence, f"no Nepali for: {sentence}"
    assert DEVANAGARI.search(translated)


def test_every_rule_reason_has_nepali():
    for rule in RULES:
        assert_translated(rule.reason)


def test_hidden_character_reason_has_nepali():
    reasons = analyze("Send your O​TP now to claim the pr​ize", judge=None).reasons
    assert any("invisible" in reason for reason in reasons)
    for reason in reasons:
        assert_translated(reason)


def test_every_link_reason_has_nepali():
    seen = set()
    for link in LINKS:
        finding = check_url(link)
        seen.update(finding.flags)
        for reason in finding.reasons:
            assert_translated(reason)
    assert seen == set(WEIGHTS), f"add a sample link for: {set(WEIGHTS) - seen}"


def test_advice_and_model_only_note_have_nepali():
    for verdict in ("likely_scam", "suspicious", "no_red_flags"):
        for line in advice_for(verdict):
            assert_translated(line)
    assert_translated(AI_ONLY_NOTE)


def test_ai_notes_keep_their_own_words():
    assert to_nepali("AI note: Asks for a fee.") == "AI को टिप्पणी: Asks for a fee."


def test_both_languages_come_back_together():
    result = analyze("Congratulations! You won a lottery. Pay the processing fee today.", judge=None)
    assert result.reasons and len(result.reasons_ne) == len(result.reasons)
    assert len(result.advice_ne) == len(result.advice)
