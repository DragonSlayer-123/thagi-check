from app.normalize import detect_language, extract_urls, normalize


# --- cleaning ----------------------------------------------------------------

def test_lowercases_and_collapses_whitespace():
    result = normalize("  YOU   WON \n\n a PRIZE  ")
    assert result.text == "you won a prize"


def test_devanagari_digits_become_ascii_digits():
    result = normalize("रु. ५,००० पठाउनुहोस्")
    assert "5,000" in result.text


def test_zero_width_characters_are_removed_and_flagged():
    hidden = "f​re‌e pr‍ize".replace("", "")
    result = normalize(hidden)
    assert result.text == "free prize"
    assert "zero_width_chars" in result.obfuscation_flags


def test_clean_text_has_no_flags():
    assert normalize("Your OTP is 123456").obfuscation_flags == []


def test_fullwidth_letters_are_folded():
    result = normalize("ＦＲＥＥ ＰＲＩＺＥ")
    assert result.text == "free prize"


def test_odd_input_does_not_crash():
    assert normalize("").language == "unknown"
    assert normalize("12345 !!!").language == "unknown"
    assert normalize("😀😀").tokens == []


# --- language ----------------------------------------------------------------

def test_detects_english():
    text = "Congratulations! You won a prize. Pay the processing fee to claim it."
    assert normalize(text).language == "en"


def test_detects_devanagari_nepali():
    assert normalize("तपाईंको खाता बन्द हुनेछ। तुरुन्त पठाउनुहोस्।").language == "ne"


def test_detects_romanized_nepali():
    text = "Tapai ko khata block hune bhayo. OTP code pathaunuhos natra band hunchha."
    assert normalize(text).language == "rom"


def test_english_with_one_nepali_word_stays_english():
    assert detect_language("please send the money to my khata today for the order") == "en"


def test_mixed_script_follows_the_majority():
    assert detect_language("तपाईंको खाता बन्द हुनेछ please verify OTP") == "ne"


# --- links -------------------------------------------------------------------

def test_finds_link_with_scheme():
    urls = extract_urls("Open http://esewa-kyc-verify.top/login now")
    assert urls == ["http://esewa-kyc-verify.top/login"]


def test_finds_bare_domain_link():
    assert extract_urls("Go to bit.ly/esw-kyc-np today") == ["bit.ly/esw-kyc-np"]


def test_finds_www_link():
    assert extract_urls("visit www.example-prize.xyz for details") == ["www.example-prize.xyz"]


def test_strips_trailing_punctuation_and_danda():
    assert extract_urls("Click https://a-b.click/x. Thanks") == ["https://a-b.click/x"]
    assert extract_urls("लिंक: http://nepal-bank-update.xyz।") == ["http://nepal-bank-update.xyz"]


def test_email_address_is_not_a_link():
    assert extract_urls("write to help@example.com for support") == []


def test_duplicate_links_are_listed_once():
    assert extract_urls("http://x-y.top http://x-y.top") == ["http://x-y.top"]


def test_plain_text_has_no_links():
    assert extract_urls("Your bill is Rs. 980. Pay by 20 Dec.") == []


def test_links_are_removed_from_text_no_urls():
    result = normalize("Verify now: http://esewa-kyc-verify.top/login and send the OTP")
    assert result.urls == ["http://esewa-kyc-verify.top/login"]
    assert "esewa-kyc-verify" not in result.text_no_urls
    assert "http://esewa-kyc-verify.top/login" in result.text


# --- Romanized Nepali spelling -----------------------------------------------

def test_romanized_spelling_variants_are_folded():
    result = normalize("Tapai ko khata ma paisaa xa. Ke xaina? Tapaai ko khata band hunchha.")
    assert result.language == "rom"
    assert "paisa" in result.tokens
    assert "paisaa" not in result.tokens
    assert "cha" in result.tokens
    assert "chaina" in result.tokens


def test_variants_are_not_folded_in_english_text():
    result = normalize("Mr Xa sent the report. Please read the report today.")
    assert result.language == "en"
    assert "xa" in result.tokens


def test_tokens_keep_devanagari_words_whole():
    result = normalize("तपाईंको खाता बन्द हुनेछ।")
    assert result.tokens == ["तपाईंको", "खाता", "बन्द", "हुनेछ"]
