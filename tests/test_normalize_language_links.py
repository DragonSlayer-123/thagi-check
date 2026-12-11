from app.normalize import normalize


def test_a_link_does_not_change_the_language_guess():
    # The Nepali words are short, the link is long. The link must not win.
    result = normalize("खाता बन्द http://very-long-example-domain-name.xyz/login/verify")
    assert result.language == "ne"


def test_message_that_is_only_a_link_has_unknown_language():
    assert normalize("http://prize-claim.top/win").language == "unknown"


def test_romanized_message_with_link_is_still_romanized():
    result = normalize("Tapai ko khata band hunchha. OTP pathaunuhos: khalti-claim.online/np")
    assert result.language == "rom"
    assert result.urls == ["khalti-claim.online/np"]
