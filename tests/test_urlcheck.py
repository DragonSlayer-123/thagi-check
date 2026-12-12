import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.normalize import extract_urls
from app.scoring import SUSPICIOUS_THRESHOLD
from app.urlcheck import check_url, check_urls, registered_domain, url_engine_score
from eval.check_data import load_rows

client = TestClient(app)


def flags(url: str) -> set[str]:
    return set(check_url(url).flags)


# --- things that must be flagged ---------------------------------------------

def test_fake_wallet_link_is_flagged_hard():
    result = check_url("http://esewa-kyc-verify.top/login")
    assert "brand_lookalike" in result.flags
    assert result.score >= 0.70


@pytest.mark.parametrize(
    "url, expected",
    [
        ("khalti-claim.online/np", "brand_lookalike"),
        ("https://daraz-megasale.top", "brand_lookalike"),
        ("https://esewa.com.np.verify-now.top", "brand_lookalike"),
        ("https://3sewa-login.com", "brand_lookalike"),          # digit swapped for a letter
        ("https://imepay-secure.net", "brand_lookalike"),
        ("https://esewaa.com", "brand_lookalike"),
        ("https://esewq.com", "brand_typo"),
        ("bit.ly/esw-kyc-np", "url_shortener"),
        ("http://cashgrow-app.top/app-release.apk", "apk_download"),
        ("http://203.0.113.45/mbanking/verify", "ip_address_host"),
        ("http://3232235777/login", "ip_address_host"),
        ("http://esewa.com.np@evil-site.top/x", "userinfo_trick"),
        ("https://xn--esewa-9ua.com", "punycode"),
        ("https://my-site.000webhostapp.com/login", "free_hosting"),
        ("https://a-b-c-d-e.com", "many_hyphens"),
        ("https://secure-mbanking-np.click", "suspicious_tld"),
        ("https://evil.example.top/esewa/login", "brand_in_path"),
    ],
)
def test_expected_flag_is_raised(url, expected):
    assert expected in flags(url)


def test_several_weak_flags_add_up():
    one = check_url("https://secure-mbanking-np.click")
    assert 0.40 <= one.score < 0.70
    assert check_url("http://secure-verify-bank-np.click/login").score > one.score


# --- things that must NOT be flagged -----------------------------------------

@pytest.mark.parametrize(
    "url",
    [
        "https://esewa.com.np/receipt/123",
        "https://www.daraz.com.np/",
        "https://khalti.com",
        "https://chat.whatsapp.com/ABCdef123",
        "https://meet.google.com/abc-defg-hij",
        "https://play.google.com/store/apps/details?id=com.esewa",
        "https://www.facebook.com/esewa",
        "https://hotpot-store.com",          # contains "otp" inside a word
        "https://khalid-store.com",
        "https://www.nepalpolice.gov.np",
        "https://cyberbureau.nepalpolice.gov.np/report",
    ],
)
def test_ordinary_and_official_links_get_no_flags(url):
    result = check_url(url)
    assert result.flags == []
    assert result.score == 0.0


def test_a_shortener_alone_is_not_enough_for_suspicious():
    result = check_url("bit.ly/college-routine-5")
    assert result.flags == ["url_shortener"]
    assert result.score < SUSPICIOUS_THRESHOLD


def test_official_name_inside_another_domain_is_not_official():
    # "esewa.com.np" appears in the link, but the real domain is evil.top
    assert "brand_lookalike" in flags("https://esewa.com.np.evil.top")
    assert registered_domain("a.b.esewa.com.np") == "esewa.com.np"
    assert registered_domain("login.evil.top") == "evil.top"


# --- robustness and reasons --------------------------------------------------

@pytest.mark.parametrize("junk", ["", "   ", "http://", "http://[::1", "://x", "a" * 5000, "http://a b.com", "http://\x00.com"])
def test_odd_input_never_crashes(junk):
    result = check_url(junk)
    assert 0.0 <= result.score <= 1.0


def test_every_flag_has_a_reason_in_plain_words():
    result = check_url("http://esewa-kyc-verify.top/login")
    assert len(result.reasons) == len(result.flags)
    assert all(len(reason) > 20 for reason in result.reasons)


def test_message_score_is_the_riskiest_link_and_none_without_links():
    findings = check_urls(["https://khalti.com", "http://esewa-kyc-verify.top/login"])
    assert url_engine_score(findings) == findings[1].score
    assert url_engine_score([]) is None


# --- the dev set (never the locked test set) ---------------------------------

def _dev_links(label: str) -> list[tuple[str, str]]:
    found = []
    for row in load_rows():
        if row["split"] != "dev" or row["label"] != label:
            continue
        for url in extract_urls(row["text"].lower()):
            found.append((row["id"], url))
    return found


def test_no_legit_dev_message_has_a_link_that_reaches_suspicious():
    bad = [(i, u, check_url(u).score) for i, u in _dev_links("legit") if check_url(u).score >= SUSPICIOUS_THRESHOLD]
    assert bad == []


def test_most_scam_dev_links_reach_suspicious_or_higher():
    links = _dev_links("scam")
    hit = [1 for _, u in links if check_url(u).score >= SUSPICIOUS_THRESHOLD]
    assert links and len(hit) / len(links) >= 0.9


# --- through the API ---------------------------------------------------------

def test_api_flags_a_fake_wallet_link():
    body = client.post("/analyze", json={"text": "Verify your account: http://esewa-kyc-verify.top/login"}).json()
    assert body["engines"]["url"] >= 0.70
    assert body["verdict"] == "likely_scam"
    assert body["urls"][0]["flags"]
    assert any("eSewa" in reason for reason in body["reasons"])


def test_api_leaves_an_official_link_alone():
    body = client.post("/analyze", json={"text": "Track your order at https://www.daraz.com.np/"}).json()
    assert body["engines"]["url"] == 0.0
    assert body["verdict"] == "no_red_flags"
    assert body["reasons"] == []


def test_api_message_without_links_leaves_the_link_engine_empty():
    body = client.post("/analyze", json={"text": "hello there"}).json()
    assert body["engines"]["url"] is None
