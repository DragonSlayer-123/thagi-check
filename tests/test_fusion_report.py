import json

from eval.check_data import load_rows
from eval.fusion_report import main, tally


def test_tally_separates_scams_from_legit_messages():
    rows = [{"label": "scam"}, {"label": "suspicious"}, {"label": "legit"}, {"label": "legit"}]
    counts = tally(rows, ["likely_scam", "no_red_flags", "suspicious", "no_red_flags"])
    assert (counts["scams"], counts["scams_flagged"], counts["scams_likely"]) == (2, 1, 1)
    assert (counts["legit"], counts["legit_flagged"], counts["legit_likely"]) == (2, 1, 0)


def test_report_runs_from_saved_answers_without_a_model(tmp_path, capsys):
    ids = [row["id"] for row in load_rows() if row["split"] == "dev"][:5]
    answers = [{"id": i, "llm_score": 0.9, "llm_type": "other", "llm_reasons": []} for i in ids]
    results = tmp_path / "saved.json"
    results.write_text(json.dumps({"data": "messages.csv", "per_message": {"llama3.1:8b": answers}}),
                       encoding="utf-8")
    assert main(["--results", str(results)]) == 0
    assert "messages.csv, 5 messages" in capsys.readouterr().out


def test_report_explains_a_missing_results_file(tmp_path, capsys):
    assert main(["--results", str(tmp_path / "nothing.json")]) == 1
    assert "compare_models.py" in capsys.readouterr().out
