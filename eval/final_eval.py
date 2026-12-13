"""The final evaluation on the locked test set. Run it once.

    python eval/final_eval.py --check   # is everything ready? reads no test results
    python eval/final_eval.py           # the real run

It measures the rules and link checker alone, then the whole app with the local
AI judge, and saves both to eval/results/final_test.json and final_test.md.

It saves nothing and shows no numbers unless the model answered every message,
and it will not run again once results are saved.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import llm  # noqa: E402
from app.scoring import MODEL_CAP  # noqa: E402
from eval.check_data import DEFAULT_PATH, load_rows, validate  # noqa: E402
from eval.llm_cache import CachedJudge  # noqa: E402
from eval.run_eval import compute_metrics, evaluate, find_errors, format_report, predict  # noqa: E402

RESULTS_DIR = ROOT / "eval" / "results"
# Folders whose contents decide the numbers. They must be committed before the run.
MEASURED = ["app", "data", "eval/check_data.py", "eval/run_eval.py", "eval/final_eval.py", "eval/llm_cache.py"]


def fingerprint(rows: list[dict]) -> str:
    """Changes if any test message or label changes. Line endings do not matter."""
    content = [[r["id"], r["text"], r["language"], r["label"], r["scam_type"]] for r in rows]
    content.sort()
    return hashlib.sha256(json.dumps(content, ensure_ascii=False).encode("utf-8")).hexdigest()


def git_state() -> tuple[str, list[str]]:
    """(commit id, measured files with uncommitted changes)."""
    def git(*args: str) -> str:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout

    try:
        commit = git("rev-parse", "HEAD").strip()
        changed = git("status", "--porcelain", "--", *MEASURED).splitlines()
    except (OSError, subprocess.CalledProcessError):
        return "unknown", []
    return commit, [line[3:] for line in changed]


def _count(records: list[dict], label: str, verdicts: tuple[str, ...]) -> str:
    rows = [r for r in records if r["label"] == label]
    return f"{sum(r['verdict'] in verdicts for r in rows)} of {len(rows)}"


def _percent(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.0f}%"


def markdown(model: str, rows: list[dict], runs: dict[str, list[dict]]) -> str:
    """A table ready to paste into the README."""
    flagged = ("suspicious", "likely_scam")
    lines = [
        "## Final test results",
        "",
        f"Locked test set of {len(rows)} messages, run once. Model: `{model}`.",
        "",
        "| | Rules and links only | Whole app |",
        "|---|---|---|",
    ]
    table = [
        ("Scams flagged", lambda r: _count(r, "scam", flagged)),
        ("Scams called likely scam", lambda r: _count(r, "scam", ("likely_scam",))),
        ("Legitimate messages flagged", lambda r: _count(r, "legit", flagged)),
        ("Legitimate messages called likely scam", lambda r: _count(r, "legit", ("likely_scam",))),
        ("Messages labelled suspicious that were flagged", lambda r: _count(r, "suspicious", flagged)),
        ("Precision", lambda r: _percent(compute_metrics(r)["detection"]["precision"])),
        ("Recall", lambda r: _percent(compute_metrics(r)["detection"]["recall"])),
        ("F1", lambda r: _percent(compute_metrics(r)["detection"]["f1"])),
    ]
    for name, value in table:
        lines.append(f"| {name} | " + " | ".join(value(records) for records in runs.values()) + " |")
    lines += [
        "",
        "**Read these with care.** The test messages are synthetic, drafted by Claude, the AI tool that also "
        "helped write the rules. None is a real message, and the set is small. Expect worse results on real ones.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None, *, inner=llm.judge, status=llm.status, warm_up=llm.warm_up,
         git=git_state) -> int:
    parser = argparse.ArgumentParser(description="Final evaluation on the locked test set.")
    parser.add_argument("--check", action="store_true", help="only check that the real run is ready")
    parser.add_argument("--data", type=Path, default=DEFAULT_PATH, help=argparse.SUPPRESS)
    parser.add_argument("--out-dir", type=Path, default=RESULTS_DIR, help=argparse.SUPPRESS)
    parser.add_argument("--cache-dir", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    json_path = args.out_dir / "final_test.json"
    if json_path.exists():
        print(f"The final evaluation was already run. Results are in {json_path.parent}.")
        return 1

    rows = load_rows(args.data)
    problems = validate(rows)
    if problems:
        print(f"{args.data.name} has problems, fix them first:\n  " + "\n  ".join(problems))
        return 1
    test = [r for r in rows if r["split"] == "test"]
    if not test:
        print("There are no rows marked 'test'.")
        return 1

    commit, changed = git()
    if changed:
        print("Commit these first, so the results name the exact code they came from:\n  " + "\n  ".join(changed))
        return 1

    env = llm.config_from_env()
    config = llm.LlmConfig(enabled=True, model=env.model, host=env.host,
                           timeout=max(env.timeout, 120.0), allow_remote=env.allow_remote)
    info = status(config)
    if not info["available"]:
        print(f"The AI judge is not ready: {info['reason']}")
        return 1
    print(f"Loading {config.model}. This can take a minute.")
    if not warm_up(config):
        print("The model did not answer a test message. Nothing was run.")
        return 1

    if args.check:
        print(f"Ready: {len(test)} test messages, model {config.model}. Run again without --check to do it.")
        return 0

    judge = CachedJudge(config, cache_dir=args.cache_dir, inner=inner)
    print(f"Asking the model about {len(test)} messages...")
    answers = {}
    for number, row in enumerate(test, 1):
        answers[row["text"]] = judge(row["text"])
        print(f"  {number}/{len(test)}", end="\r", flush=True)
    if judge.failures:
        print(f"\n{judge.failures} message(s) got no usable answer, so nothing was saved and no numbers are shown.\n"
              "Run the same command again. Answers already received are kept.")
        return 1

    runs = {
        "rules_and_links": evaluate(test, "all", predictor=lambda t, e: predict(t, e, None)),
        "whole_app": evaluate(test, "all", predictor=lambda t, e: predict(t, e, answers.__getitem__)),
    }
    for name, records in runs.items():
        print("\n" + format_report(compute_metrics(records), "test", name))

    results = {
        "model": config.model,
        "prompt_version": llm.PROMPT_VERSION,
        "model_cap": MODEL_CAP,
        "commit": commit,
        "test_set_sha256": fingerprint(test),
        "messages": len(test),
        "runs": {
            name: {
                "metrics": compute_metrics(records),
                "mistakes": [{key: e[key] for key in ("id", "kind", "label", "verdict", "score")}
                             for e in find_errors(records)],
            }
            for name, records in runs.items()
        },
    }
    args.out_dir.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    (args.out_dir / "final_test.md").write_text(markdown(config.model, test, runs), encoding="utf-8")
    print(f"\nSaved final_test.json and final_test.md in {args.out_dir}.")
    print("The test set is now used. Do not change the rules, the prompt or the scoring after this.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
