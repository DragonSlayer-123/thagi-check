"""The final run is tested on made-up rows. The real test set is never opened here
except to check that it still matches saved results."""
import json

import pytest

from app.llm import LlmResult
from eval import final_eval
from eval.check_data import load_rows

ROWS = """id,text,language,label,scam_type,source,split
x1,Congratulations you won a lottery. Pay the processing fee today.,en,scam,lottery,synthetic,test
x2,See you at the library at four.,en,legit,none,synthetic,test
x3,This row is for development only.,en,legit,none,synthetic,dev
"""


def answer(text, config):
    return LlmResult(score=0.1, scam_type="none", reasons=[], model=config.model, latency_s=0.0)


@pytest.fixture
def run(tmp_path, monkeypatch):
    data = tmp_path / "rows.csv"
    data.write_text(ROWS, encoding="utf-8")
    monkeypatch.setattr(final_eval, "validate", lambda rows: [])   # the real checks need a bigger set

    def go(*extra, inner=answer, changed=(), ready=True):
        return final_eval.main(
            ["--data", str(data), "--out-dir", str(tmp_path / "out"), "--cache-dir", str(tmp_path / "cache"), *extra],
            inner=inner,
            status=lambda config: {"available": ready, "reason": "Ollama is not running"},
            warm_up=lambda config: True,
            git=lambda: ("abc123", list(changed)),
        )
    go.out = tmp_path / "out"
    return go


def test_saves_results_for_test_rows_only(run):
    assert run() == 0
    results = json.loads((run.out / "final_test.json").read_text(encoding="utf-8"))
    assert results["messages"] == 2 and results["commit"] == "abc123"
    assert set(results["runs"]) == {"rules_and_links", "whole_app"}
    assert "| Scams flagged | 1 of 1 | 1 of 1 |" in (run.out / "final_test.md").read_text(encoding="utf-8")


def test_runs_only_once(run, capsys):
    assert run() == 0
    assert run() == 1
    assert "already run" in capsys.readouterr().out


def test_a_missing_answer_saves_and_shows_nothing(run, capsys):
    flaky = lambda text, config: None if "library" in text else answer(text, config)
    assert run(inner=flaky) == 1
    assert not (run.out / "final_test.json").exists()
    assert "precision" not in capsys.readouterr().out
    assert run() == 0                       # trying again works


@pytest.mark.parametrize("kwargs", [{"changed": ["app/rules.py"]}, {"ready": False}])
def test_refuses_when_not_ready(run, kwargs):
    assert run(**kwargs) == 1
    assert not run.out.exists()


def test_check_runs_nothing(run):
    def forbidden(text, config):
        raise AssertionError("--check must not ask about test messages")
    assert run("--check", inner=forbidden) == 0
    assert not run.out.exists()


def test_test_set_is_unchanged_since_the_final_run():
    path = final_eval.RESULTS_DIR / "final_test.json"
    if not path.exists():
        pytest.skip("the final evaluation has not been run yet")
    saved = json.loads(path.read_text(encoding="utf-8"))
    test = [r for r in load_rows() if r["split"] == "test"]
    assert final_eval.fingerprint(test) == saved["test_set_sha256"]
