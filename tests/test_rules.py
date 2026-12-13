import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.normalize import normalize
from app.rules import RULES, analyze_rules, prepare
from app.scoring import SUSPICIOUS_THRESHOLD, LIKELY_SCAM_THRESHOLD
from eval.check_data import load_rows
from eval.run_eval import compute_metrics, evaluate

client = TestClient(app)


def score(text: str) -> float:
    return analyze_rules(normalize(text)).score


def ids(text: str) -> set[str]:
    return {hit.id for hit in analyze_rules(normalize(text)).hits}


# These messages are written for the tests and are not in data/messages.csv.

# --- asking for secrets ------------------------------------------------------

@pytest.mark.parametrize(
    "text",
    [
        "Please reply with your OTP so we can restore the account.",
        "Verify your wallet: enter the verification code you just received.",
        "Tapai ko OTP bhannuhos, ma khata thik gardinchhu.",
        "Password halnuhos natra khata band hunchha.",
        "कृपया आफ्नो पिन र पासवर्ड पठाउनुहोस्।",
    ],
)
def test_asking_for_a_secret_is_flagged(text):
    assert "credential_request" in ids(text)
    assert score(text) >= SUSPICIOUS_THRESHOLD


@pytest.mark.parametrize(
    "text",
    [
        "Your OTP is 123456. Never share it with anyone.",
        "Do not share this code with anyone, including bank staff.",
        "We will never ask for your PIN or password by SMS, call or link.",
        "OTP: 735190. Yo code kasaisanga share nagarnuhos.",
        "सावधान: बैंकले कहिल्यै पिन सोध्दैन। कसैलाई नभन्नुहोस्।",
    ],
)
def test_warnings_are_not_mistaken_for_requests(text):
    assert score(text) == 0.0


def test_delivery_code_for_the_rider_is_not_a_secret():
    assert score("Please share the delivery code 4417 with the rider when the food arrives.") == 0.0
    assert score("Rider lai delivery code dinuhos, gate ma pugyo.") == 0.0


def test_prepare_drops_only_the_warning_sentence():
    text = prepare("send your otp now. never share it with anyone. thank you")
    assert "send your otp" in text
    assert "never share" not in text


# --- the other scam families -------------------------------------------------

@pytest.mark.parametrize(
    "text, expected_type",
    [
        ("You are today's lucky winner of a free iPhone. Claim your prize now.", "lottery"),
        ("Hiring for Qatar, visa processing included. Pay Rs 30,000 registration fee to our agent.", "fake_job"),
        ("Your package is stuck at customs. Pay a clearance fee of Rs 3,000 to release it.", "parcel"),
        ("Pay 100% advance for the bike, no cash on delivery, no return.", "shopping"),
        ("Instant loan approved with no documents. Pay Rs 2,000 insurance fee first.", "loan_investment"),
        ("Your wallet will be blocked tonight. Send the OTP to keep it active.", "otp_phishing"),
    ],
)
def test_scam_type_follows_the_evidence(text, expected_type):
    result = analyze_rules(normalize(text))
    assert result.scam_type == expected_type
    assert result.score >= SUSPICIOUS_THRESHOLD


def test_a_prize_with_a_fee_is_stronger_than_a_prize_alone():
    prize = score("You are today's lucky winner of a free iPhone. Claim your prize now.")
    with_fee = score("You are today's lucky winner of a free iPhone. Pay Rs 1,000 fee to claim your prize.")
    assert SUSPICIOUS_THRESHOLD <= prize < LIKELY_SCAM_THRESHOLD
    assert with_fee >= LIKELY_SCAM_THRESHOLD


def test_fee_to_receive_something_is_strong_on_its_own_family():
    assert score("Pay a Rs 500 handling fee to receive your gift.") >= SUSPICIOUS_THRESHOLD


def test_late_fee_in_a_bill_is_not_an_advance_fee():
    assert "advance_fee" not in ids("Pay at the counter by 25 Dec to avoid a late fee.")


# --- legit messages must stay quiet ------------------------------------------

@pytest.mark.parametrize(
    "text",
    [
        "Your account was credited with Rs 5,000. Balance Rs 12,000.",
        "Meeting moved to 3 PM, please confirm by reply.",
        "Hijo ko class ko notes pathaidiyeko chhu.",
        "तपाईंको रिचार्ज सफल भयो। धन्यवाद।",
        "Congratulations on passing the exam! See you at the party tonight.",
        "Your parcel arrived at the gate. Please collect it.",
    ],
)
def test_ordinary_messages_score_zero_or_low(text):
    assert score(text) < SUSPICIOUS_THRESHOLD


# --- scoring and structure ---------------------------------------------------

def test_signals_add_up_and_stay_in_range():
    one = score("Hurry, today only.")
    more = score("Hurry, today only. Your wallet will be blocked. Send your OTP.")
    assert 0.0 < one < more <= 1.0


def test_each_rule_counts_once():
    once = score("send your otp")
    assert score("send your otp. send your otp. send your otp.") == once


def test_hidden_characters_are_a_signal():
    assert "hidden_characters" in ids("fr​ee pr​ize")


def test_odd_input_never_crashes():
    for text in ["", "   ", "😀😀", "12345", "a" * 5000, "।।।", "रु. रु. रु."]:
        assert 0.0 <= score(text) <= 1.0


def test_rule_table_is_well_formed():
    seen = set()
    for rule in RULES:
        assert rule.id not in seen
        seen.add(rule.id)
        assert 0.0 < rule.weight < 1.0
        assert len(rule.reason) > 25
        assert rule.patterns


def test_hits_come_back_strongest_first_with_reasons():
    result = analyze_rules(normalize("Hurry! Your wallet will be blocked. Send your OTP."))
    weights = [hit.weight for hit in result.hits]
    assert weights == sorted(weights, reverse=True)
    assert len(result.reasons) == len(result.hits)


# --- through the API ---------------------------------------------------------

def test_api_scam_gets_a_verdict_a_type_reasons_and_advice():
    body = client.post("/analyze", json={"text": "Your wallet will be blocked tonight. Send your OTP now."}).json()
    assert body["verdict"] == "likely_scam"
    assert body["scam_type"] == "otp_phishing"
    assert body["reasons"]
    assert any("OTP" in line for line in body["advice"])
    assert body["engines"]["rules"] >= 0.70


def test_api_quiet_message_says_no_red_flags_and_never_safe():
    body = client.post("/analyze", json={"text": "Meeting moved to 3 PM."}).json()
    assert body["verdict"] == "no_red_flags"
    assert body["scam_type"] == "none"
    assert body["reasons"] == []
    assert "does not prove the message is safe" in " ".join(body["advice"])


# --- regression guard on the dev set -----------------------------------------

def test_legit_dev_messages_are_not_flagged():
    """False alarms matter most. Fails if a rule change starts flagging legit dev messages."""
    dev = [row for row in load_rows() if row["split"] == "dev"]
    metrics = compute_metrics(evaluate(dev))
    assert metrics["detection"]["false_positive_rate"] <= 0.05


# --- v2 regression tests ------------------------------------------------------
# Each one guards a mistake found on messages written after the rules were frozen.

def test_nepali_money_with_a_dotted_rupee_sign_is_still_matched():
    # "रु." used to leave two spaces and the amount pattern missed it
    assert "send_money_request" in ids("प्रशासनिक खर्च रु. ३,००० तुरुन्त पठाउनुहोस्।")


def test_wrong_transfer_needs_money_to_be_involved():
    assert "wrong_transfer" in ids("Sir I sent Rs 9,000 to your account by mistake, please return it today.")
    assert "wrong_transfer" in ids("Dai mero Rs. 5,000 galti le tapai ko khata ma gayo, farkaidinuhos.")
    assert "wrong_transfer" not in ids("Galti le mero charger tapai ko bag ma pareko raichha, farkaidinu hola.")
    assert "wrong_transfer" not in ids("I sent that photo by mistake. Please delete it and return my call.")


def test_a_team_winning_a_cup_is_not_a_lottery_win():
    assert "prize_claim" not in ids("Our team has won the cup and Rs. 20,000 prize money, treat tonight!")
    assert "prize_claim" in ids("Your mobile number has won Rs. 10,00,000 in the draw.")
    assert "prize_claim" in ids("Your number was randomly picked to receive 5,00,000 NPR.")


def test_private_group_is_only_suspicious_near_profit_talk():
    assert "investment_lure" not in ids("Join our private group for the Python study circle on Friday.")
    assert "investment_lure" in ids("Join our private group, withdraw profit every day.")


def test_service_cut_for_maintenance_is_not_a_bill_threat():
    assert score("Internet service will be disconnected from 2 AM to 4 AM on Saturday for an upgrade.") < SUSPICIOUS_THRESHOLD
    assert score("Your electricity bill is Rs 2,300. If unpaid by 30 Dec the connection may be disconnected. Pay at any counter.") < SUSPICIOUS_THRESHOLD


def test_scam_wordings_the_v1_rules_missed_are_now_caught():
    for text in [
        "Your electricity meter will be removed today as KYC was not updated. Call our officer on 98XXXXXXXX.",
        "Share the 16 digit number, expiry and the code on the back to reactivate your card.",
        "Dubai ma vacancy chha. Medical ra visa ko lagi Rs 55,000 chahinchha.",
        "Bitcoin ma lagani garnuhos, 15 din ma 3 gunaa paisa.",
        "Ma tapai ko cousin hu, naya number ho. Jaruri Rs. 10,000 eSewa gardinuhola.",
    ]:
        assert score(text) >= SUSPICIOUS_THRESHOLD, text


def test_a_fee_name_alone_is_weaker_than_being_told_to_pay_it():
    named = score("Registration fee Rs 500 received. Thank you.")
    told_to_pay = score("Pay the registration fee Rs 500 to confirm your seat.")
    assert named < SUSPICIOUS_THRESHOLD <= told_to_pay
