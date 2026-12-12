from eval.run_eval import compute_metrics, evaluate, find_errors, main


def rec(label, verdict, language="en", scam_type="none", predicted="none"):
    return {
        "id": "x", "text": "t", "language": language, "label": label, "scam_type": scam_type,
        "split": "dev", "verdict": verdict, "score": 0.5, "predicted_type": predicted,
    }


def test_metrics_on_a_tiny_known_example():
    records = [
        rec("scam", "likely_scam", scam_type="lottery", predicted="lottery"),   # caught, type right
        rec("scam", "suspicious", scam_type="parcel", predicted="other"),       # caught, type wrong
        rec("scam", "no_red_flags", scam_type="fake_job"),                      # missed
        rec("legit", "likely_scam", predicted="other"),                         # false alarm
        rec("legit", "no_red_flags"),
        rec("legit", "no_red_flags"),
        rec("legit", "no_red_flags"),
    ]
    m = compute_metrics(records)
    d = m["detection"]
    assert (d["tp"], d["fn"], d["fp"], d["tn"]) == (2, 1, 1, 3)
    assert d["precision"] == 2 / 3
    assert d["recall"] == 2 / 3
    assert d["false_positive_rate"] == 1 / 4
    assert m["scam_recall_as_likely_scam"] == 1 / 3
    assert m["scam_type_accuracy_among_caught"] == 1 / 2
    assert m["confusion"]["scam"] == {"likely_scam": 1, "suspicious": 1, "no_red_flags": 1}


def test_suspicious_label_counts_as_something_to_flag():
    d = compute_metrics([rec("suspicious", "suspicious"), rec("suspicious", "no_red_flags")])["detection"]
    assert d["tp"] == 1 and d["fn"] == 1


def test_empty_groups_give_none_not_a_crash():
    m = compute_metrics([rec("legit", "no_red_flags")])
    assert m["detection"]["precision"] is None
    assert m["detection"]["recall"] is None
    assert m["detection"]["false_positive_rate"] == 0.0


def test_find_errors_lists_misses_and_false_alarms_only():
    records = [
        rec("scam", "no_red_flags"), rec("legit", "suspicious"),
        rec("scam", "likely_scam"), rec("legit", "no_red_flags"),
    ]
    kinds = [e["kind"] for e in find_errors(records)]
    assert kinds == ["MISS", "FALSE ALARM"]


def test_evaluate_uses_the_predictor_it_is_given():
    rows = [{"id": "a", "text": "hello", "language": "en", "label": "legit", "scam_type": "none", "split": "dev"}]
    out = evaluate(rows, predictor=lambda text, engine: {"verdict": "suspicious", "score": 0.5, "scam_type": "other"})
    assert out[0]["verdict"] == "suspicious" and out[0]["predicted_type"] == "other"


def test_locked_test_set_is_refused_without_final(capsys):
    assert main(["--split", "test"]) == 2
    assert "locked" in capsys.readouterr().out
