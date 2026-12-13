"""Problems found while trying the app with awkward input."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.normalize import extract_urls, normalize
from app.pipeline import analyze

client = TestClient(app)


@pytest.mark.parametrize("text, link", [
    ("bit.ly/abcमा क्लिक गर्नुहोस्", "bit.ly/abc"),
    ("esewa-kyc.topमा जानुहोस्", "esewa-kyc.top"),
    ("यो लिङ्कbit.ly/abc हेर्नुहोस्", "bit.ly/abc"),
    ("लिङ्कhttp://esewa-kyc.top/loginमा।", "http://esewa-kyc.top/login"),
    ("“bit.ly/abc”", "bit.ly/abc"),
    ("https://example.com/wiki/नेपाल", "https://example.com/wiki/नेपाल"),
])
def test_links_written_against_nepali_text_are_found(text, link):
    assert extract_urls(text) == [link]


def test_email_addresses_are_still_not_links():
    assert extract_urls("ram@gmail.com लाई पठाउनुहोस्") == []


@pytest.mark.parametrize("text", [
    "तपाईंको सामान आज घर पुर्\u200dयाइनेछ।",
    "आमा, मैले फारम भर्\u200c\u200dया।",
    "Family photo \U0001F468\u200d\U0001F469\u200d\U0001F467 sent",
    "\ufeffSee you at four.",
])
def test_normal_writing_is_not_called_hidden_characters(text):
    assert "zero_width_chars" not in normalize(text).obfuscation_flags
    assert analyze(text, judge=None).score == 0


@pytest.mark.parametrize("text", ["Send your O\u200bTP", "cli\u200dck here", "पै\u200bसा पठाउनुहोस्"])
def test_characters_hidden_inside_words_are_still_caught(text):
    assert "zero_width_chars" in normalize(text).obfuscation_flags


def test_a_broken_emoji_does_not_crash():
    response = client.post("/analyze", content=b'{"text": "hello \\ud800 world"}',
                           headers={"Content-Type": "application/json"})
    assert response.status_code == 200


def test_the_box_never_cuts_a_long_message_short():
    html = (Path(__file__).resolve().parent.parent / "web" / "index.html").read_text(encoding="utf-8")
    assert "maxlength" not in html
