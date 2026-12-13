import json

import pytest

from app.llm import LlmConfig, LlmResult
from eval import compare_models as cm
from eval import llm_cache
from eval.llm_cache import CachedJudge
from eval.run_eval import main as run_eval_main


def result(score=0.9, kind="other"):
    return LlmResult(score=score, scam_type=kind, reasons=["r"], model="m", latency_s=0.5)


class Counter:
    """Stands in for app.llm.judge and counts how often it is really asked."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = 0

    def __call__(self, text, config):
        self.calls += 1
        return self.answers.pop(0)


# --- the cache ---------------------------------------------------------------

def test_a_repeated_message_is_answered_from_the_cache(tmp_path):
    inner = Counter([result(0.9)])
    judge = CachedJudge(LlmConfig(model="m1"), cache_dir=tmp_path, inner=inner)
    first, second = judge("hello"), judge("hello")
    assert inner.calls == 1 and judge.hits == 1
    assert first.score == second.score == 0.9 and second.model == "m1"


def test_the_cache_survives_a_restart(tmp_path):
    CachedJudge(LlmConfig(model="m1"), cache_dir=tmp_path, inner=Counter([result(0.7)]))("hello")
    inner = Counter([])
    again = CachedJudge(LlmConfig(model="m1"), cache_dir=tmp_path, inner=inner)("hello")
    assert again.score == 0.7 and inner.calls == 0


def test_failures_are_not_saved_so_they_are_tried_again(tmp_path):
    inner = Counter([None, result(0.4)])
    judge = CachedJudge(LlmConfig(model="m1"), cache_dir=tmp_path, inner=inner)
    assert judge("hello") is None and judge.failures == 1
    assert judge("hello").score == 0.4 and inner.calls == 2


def test_another_model_never_reuses_an_answer(tmp_path):
    CachedJudge(LlmConfig(model="m1"), cache_dir=tmp_path, inner=Counter([result(0.9)]))("hello")
    inner = Counter([result(0.1)])
    assert CachedJudge(LlmConfig(model="m2"), cache_dir=tmp_path, inner=inner)("hello").score == 0.1


def test_a_changed_prompt_version_never_reuses_an_answer(tmp_path, monkeypatch):
    CachedJudge(LlmConfig(model="m1"), cache_dir=tmp_path, inner=Counter([result(0.9)]))("hello")
    monkeypatch.setattr(llm_cache, "PROMPT_VERSION", "v2")
    inner = Counter([result(0.2)])
    assert CachedJudge(LlmConfig(model="m1"), cache_dir=tmp_path, inner=inner)("hello").score == 0.2


def test_a_damaged_cache_line_is_skipped(tmp_path):
    judge = CachedJudge(LlmConfig(model="m1"), cache_dir=tmp_path, inner=Counter([result(0.6)]))
    judge("hello")
    path = next(tmp_path.glob("llm_*.jsonl"))
    path.write_text("not json\n" + path.read_text(encoding="utf-8"), encoding="utf-8")
    again = CachedJudge(LlmConfig(model="m1"), cache_dir=tmp_path, inner=Counter([]))
    assert again("hello").score == 0.6


def test_no_cache_option_always_asks(tmp_path):
    inner = Counter([result(0.9), result(0.8)])
    judge = CachedJudge(LlmConfig(model="m1"), cache_dir=tmp_path, use_cache=False, inner=inner)
    judge("hello"), judge("hello")
    assert inner.calls == 2 and list(tmp_path.iterdir()) == []


# --- the maths ---------------------------------------------------------------

def test_auc_known_values():
    assert cm.auc([0.9, 0.8], [0.1, 0.2]) == 1.0
    assert cm.auc([0.1, 0.2], [0.9, 0.8]) == 0.0
    assert cm.auc([0.5], [0.5]) == 0.5
    assert cm.auc([0.9, 0.2], [0.5, 0.1]) == 0.75
    assert cm.auc([], [0.1]) is None


def make_rows():
    # label, language
    spec = [("scam", "en"), ("scam", "ne"), ("scam", "rom"), ("suspicious", "en"), ("legit", "en"), ("legit", "ne")]
    return [{"label": label, "language": lang, "id": f"x{i}", "text": "t"} for i, (label, lang) in enumerate(spec)]


def test_summary_counts_rescued_scams_and_new_alarms():
    rows = make_rows()
    base = [0.9, 0.0, 0.0, 0.0, 0.0, 0.0]          # rules+links catch only row 0
    llm_scores = [0.9, 0.8, None, 0.5, 0.6, 0.1]    # model catches rows 1 and 3, no answer on row 2, flags legit row 4
    s = cm.summarize_model(rows, base, llm_scores, [1.0, 2.0, 3.0])
    assert s["scams_missed_by_rules_and_links"] == 3
    assert s["rescued_scams"] == 2                   # rows 1 and 3
    assert s["new_false_alarms"] == 1                # legit row 4
    assert s["no_answer"] == 1
    assert s["median_seconds"] == 2.0
    assert s["llm_alone"]["tp"] == 3 and s["llm_alone"]["fn"] == 1 and s["llm_alone"]["fp"] == 1
    assert s["combined_max"]["fn"] == 1              # row 2 is missed by everyone
    assert s["nepali_llm_alone"]["tp"] == 1 and s["nepali_llm_alone"]["tn"] == 1


def test_table_prints_every_model_name():
    rows = make_rows()
    summary = cm.summarize_model(rows, [0.0] * 6, [0.9, 0.9, 0.9, 0.9, 0.1, 0.1], [1.0])
    text = cm.format_table({"gemma3:4b": summary, "qwen3:8b": summary})
    assert "gemma3:4b" in text and "qwen3:8b" in text and "AUC" in text


# --- the scripts, end to end with the fake server ----------------------------

def test_compare_script_runs_and_saves_per_message_scores(fake_ollama, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("OLLAMA_HOST", fake_ollama.url)
    monkeypatch.setattr(llm_cache, "CACHE_DIR", tmp_path / "cache")
    out = tmp_path / "compare.json"
    code = cm.main(["--models", "gemma3:4b", "qwen3:8b", "--limit", "6", "--out", str(out)])
    printed = capsys.readouterr().out
    assert code == 0
    assert "Skipping qwen3:8b: not pulled. Run:  ollama pull qwen3:8b" in printed
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert list(saved["summary"]) == ["gemma3:4b"]
    assert len(saved["per_message"]["gemma3:4b"]) == 6
    assert saved["per_message"]["gemma3:4b"][0]["llm_score"] == 0.9
    assert set(saved["base_scores"]) >= {row["id"] for row in saved["per_message"]["gemma3:4b"]}


def test_compare_script_explains_when_ollama_is_not_running(closed_port_url, monkeypatch, capsys):
    monkeypatch.setenv("OLLAMA_HOST", closed_port_url)
    assert cm.main(["--limit", "3"]) == 1
    assert "Ollama is not running" in capsys.readouterr().out


def test_run_eval_with_a_model_includes_the_judge(fake_ollama, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("OLLAMA_HOST", fake_ollama.url)
    monkeypatch.setattr(llm_cache, "CACHE_DIR", tmp_path / "cache")
    assert run_eval_main(["--model", "gemma3:4b", "--engine", "llm"]) == 0
    printed = capsys.readouterr().out
    assert "llm + gemma3:4b" in printed and "AI judge:" in printed


def test_run_eval_refuses_the_llm_engine_without_a_model(capsys):
    assert run_eval_main(["--engine", "llm"]) == 1
    assert "needs --model" in capsys.readouterr().out


def test_run_eval_explains_when_the_model_is_missing(fake_ollama, monkeypatch, capsys):
    monkeypatch.setenv("OLLAMA_HOST", fake_ollama.url)
    assert run_eval_main(["--model", "qwen3:8b"]) == 1
    assert "ollama pull qwen3:8b" in capsys.readouterr().out


def test_each_data_file_gets_its_own_results_file():
    from eval.check_data import DEFAULT_PATH
    from eval.compare_models import default_out

    assert default_out(DEFAULT_PATH).name == "llm_compare_dev.json"
    fresh = DEFAULT_PATH.parent / "fresh_messages.csv"
    assert default_out(fresh).name == "llm_compare_fresh_messages.json"


def test_fresh_messages_are_valid_and_not_copies():
    from eval.check_data import DEFAULT_PATH, load_rows, validate

    fresh = load_rows(DEFAULT_PATH.parent / "fresh_messages.csv")
    assert validate(fresh) == []
    assert {row["split"] for row in fresh} == {"dev"}
    main_texts = {" ".join(row["text"].lower().split()) for row in load_rows()}
    assert not [row["id"] for row in fresh if " ".join(row["text"].lower().split()) in main_texts]
