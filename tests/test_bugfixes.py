"""Problems found while trying the app with awkward input."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import llm
from app.main import app
from app.normalize import extract_urls, normalize
from app.pipeline import analyze
from app.urlcheck import check_url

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


@pytest.mark.parametrize("link", [
    "https://www.ncell.com.np/en", "https://hamrobazaar.com", "https://daraz.com",
    "https://booking-cancellation.com",
])
def test_genuine_sites_are_not_called_look_alikes(link):
    assert check_url(link).flags == []


@pytest.mark.parametrize("link", ["ncell-offer.top", "hamrobazaar-sale.top", "daraz-gift.com", "ncell.com.np.win.top"])
def test_look_alikes_of_those_sites_are_still_caught(link):
    assert "brand_lookalike" in check_url(link).flags


@pytest.mark.parametrize("link", [
    "is.gd/abc", "rb.gy/abc", "v.gd/abc", "goo.gl/abc", "s.id/abc", "shorte.st/abc",
    "bl.ink/abc", "shorturl.at/abc", "esewa-verify.sbs/login", "khalti-bonus.cyou",
    "esewa-kyc.pages.dev", "nabil.buzz/x", "192.168.4.20/esewa/login",
])
def test_links_without_http_are_found(link):
    assert extract_urls(f"open {link} now") == [link]


@pytest.mark.parametrize("text", [
    "Take care.Rest well", "See you.At five", "Version 10.0.0.1 is out", "Thik cha.Fit chau?",
])
def test_a_missing_space_is_not_a_link(text):
    assert extract_urls(text) == []


def test_the_same_reason_is_shown_once():
    reasons = analyze("http://esewa-a.top/x and http://esewa-a.top/y", judge=None).reasons
    assert len(reasons) == len(set(reasons))


@pytest.mark.parametrize("host", ["http://[", "[::1"])
def test_a_badly_written_ollama_address_does_not_crash(host):
    assert llm.judge("hello", llm.LlmConfig(host=host)) is None


@pytest.mark.parametrize("link", [
    "http://127.0.0.1:8000", "http://127.0.0.1:8000/docs", "http://localhost:8000/login", "http://[::1]:8000",
])
def test_links_to_this_computer_are_not_flagged(link):
    assert analyze(link, judge=None).score == 0


@pytest.mark.parametrize("link", ["http://192.168.1.1/login", "http://localhost.esewa-verify.top/login"])
def test_other_addresses_are_still_flagged(link):
    assert check_url(link).flags
