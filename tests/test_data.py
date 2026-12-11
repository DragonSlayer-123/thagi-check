from eval.check_data import load_rows, validate


def test_messages_csv_is_valid():
    problems = validate(load_rows())
    assert problems == [], "\n".join(problems)


def test_dataset_has_both_kinds_of_messages_and_all_languages():
    rows = load_rows()
    labels = {row["label"] for row in rows}
    languages = {row["language"] for row in rows}
    assert {"scam", "legit"} <= labels
    assert languages == {"en", "rom", "ne"}


def test_test_split_exists_and_is_separate_from_dev():
    rows = load_rows()
    splits = {row["split"] for row in rows}
    assert splits == {"dev", "test"}
