"""Compare local AI models on the dev set.

Run it on your own computer, with Ollama running:

    python eval/compare_models.py
    python eval/compare_models.py --models gemma3:4b qwen3:8b llama3.1:8b
    python eval/compare_models.py --limit 20          # quick smoke test first
    python eval/compare_models.py --errors            # also list what each model got wrong
    python eval/compare_models.py --data data/fresh_messages.csv

data/fresh_messages.csv holds messages the rules were never fitted to. Use it to
see which model catches scams the rules miss. Do not change rules to fit it.

Models that are not pulled yet are skipped with the command to pull them.
Answers are saved in eval/cache/, so you can stop with Ctrl+C and run it again
to continue, and later reports are instant.

What it measures, for each model
--------------------------------
  AUC          how well the model's score ranks scams above legit messages.
               1.0 is perfect, 0.5 is a coin flip. It does not depend on the
               threshold, so it is the fairest single number for picking a model.
  LLM alone    precision, recall and false-positive rate using the app's own
               thresholds (0.40 suspicious, 0.70 likely scam).
  rescued      scams the rules and link checker MISSED that the model flagged.
               This is what the model is for.
  new alarms   legit messages the rules and links left alone that the model
               flagged. This is the price of using it.
  combined     rules + links + model, taking the highest score. The app's fusion
               flags the same messages; it only changes how strong the verdict is.
  no answer    messages where the model gave nothing usable (timeout, bad JSON).
  median time  seconds per message.

Dev rows only. The locked test set is never used here.

Every message's scores are saved to the results file, so score fusion can be
tuned later without running any model again.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.llm import LlmConfig, config_from_env, list_models, model_is_pulled  # noqa: E402
from app.pipeline import analyze  # noqa: E402
from app.scoring import SUSPICIOUS_THRESHOLD, verdict_for  # noqa: E402
from eval.check_data import DEFAULT_PATH, load_rows, validate  # noqa: E402
from eval.llm_cache import CachedJudge  # noqa: E402
from eval.run_eval import _detection  # noqa: E402

DEFAULT_MODELS = ["gemma3:4b", "qwen3:8b", "llama3.1:8b"]
RESULTS_DIR = Path(__file__).resolve().parent / "results"


# --- pure helpers (tested without any model) ---------------------------------


def default_out(data: Path) -> Path:
    """Each data file gets its own results file, so one run never overwrites another."""
    name = "dev" if data.resolve() == DEFAULT_PATH.resolve() else data.stem
    return RESULTS_DIR / f"llm_compare_{name}.json"


def auc(positive_scores: list[float], negative_scores: list[float]) -> float | None:
    """Chance that a random scam scores higher than a random legit message (ties count half)."""
    if not positive_scores or not negative_scores:
        return None
    wins = 0.0
    for p in positive_scores:
        for n in negative_scores:
            wins += 1.0 if p > n else 0.5 if p == n else 0.0
    return wins / (len(positive_scores) * len(negative_scores))


def _as_record(row: dict, score: float | None) -> dict:
    score = 0.0 if score is None else score
    return {"label": row["label"], "language": row["language"], "verdict": verdict_for(score)}


def summarize_model(rows: list[dict], base_scores: list[float], llm_scores: list[float | None],
                    latencies: list[float]) -> dict:
    """Numbers for one model. base_scores = rules+links score for each row, same order."""
    should_flag = [row["label"] in ("scam", "suspicious") for row in rows]
    answered = [s is not None for s in llm_scores]
    llm_only = [_as_record(row, s) for row, s in zip(rows, llm_scores)]
    base_only = [_as_record(row, s) for row, s in zip(rows, base_scores)]
    combined = [_as_record(row, max(b, s or 0.0)) for row, b, s in zip(rows, base_scores, llm_scores)]

    rescued = sum(1 for flag, b, s in zip(should_flag, base_scores, llm_scores)
                  if flag and b < SUSPICIOUS_THRESHOLD and s is not None and s >= SUSPICIOUS_THRESHOLD)
    missed_by_base = sum(1 for flag, b in zip(should_flag, base_scores) if flag and b < SUSPICIOUS_THRESHOLD)
    new_alarms = sum(1 for flag, b, s in zip(should_flag, base_scores, llm_scores)
                     if not flag and b < SUSPICIOUS_THRESHOLD and s is not None and s >= SUSPICIOUS_THRESHOLD)

    pos = [s for flag, s in zip(should_flag, llm_scores) if flag and s is not None]
    neg = [s for flag, s in zip(should_flag, llm_scores) if not flag and s is not None]
    ne_rows = [(r, s) for r, s in zip(llm_only, llm_scores) if r["language"] == "ne"]

    return {
        "messages": len(rows),
        "no_answer": answered.count(False),
        "auc": auc(pos, neg),
        "llm_alone": _detection(llm_only),
        "rules_and_links": _detection(base_only),
        "combined_max": _detection(combined),
        "rescued_scams": rescued,
        "scams_missed_by_rules_and_links": missed_by_base,
        "new_false_alarms": new_alarms,
        "nepali_llm_alone": _detection([r for r, _ in ne_rows]),
        "median_seconds": round(statistics.median(latencies), 2) if latencies else None,
    }


def _pct(value) -> str:
    return "  n/a" if value is None else f"{value * 100:4.0f}%"


def format_table(results: dict[str, dict], title: str = "Dev set") -> str:
    names = list(results)
    width = max(14, *(len(n) + 2 for n in names))

    def row(label: str, fn) -> str:
        return f"  {label:<34}" + "".join(f"{fn(results[n]):>{width}}" for n in names)

    lines = ["", title + ", " + str(next(iter(results.values()))["messages"]) + " messages",
             f"  {'':<34}" + "".join(f"{n:>{width}}" for n in names)]
    lines += [
        row("AUC (ranking quality, higher=better)", lambda m: "n/a" if m["auc"] is None else f"{m['auc']:.3f}"),
        row("LLM alone: precision", lambda m: _pct(m["llm_alone"]["precision"])),
        row("LLM alone: recall", lambda m: _pct(m["llm_alone"]["recall"])),
        row("LLM alone: false-positive rate", lambda m: _pct(m["llm_alone"]["false_positive_rate"])),
        row("LLM alone: Nepali recall", lambda m: _pct(m["nepali_llm_alone"]["recall"])),
        row("Rescued (rules+links missed)", lambda m: f"{m['rescued_scams']}/{m['scams_missed_by_rules_and_links']}"),
        row("New false alarms vs rules+links", lambda m: str(m["new_false_alarms"])),
        row("Combined: recall", lambda m: _pct(m["combined_max"]["recall"])),
        row("Combined: false-positive rate", lambda m: _pct(m["combined_max"]["false_positive_rate"])),
        row("No usable answer", lambda m: f"{m['no_answer']}/{m['messages']}"),
        row("Median seconds per message", lambda m: "n/a" if m["median_seconds"] is None else f"{m['median_seconds']:.1f}"),
    ]
    base = next(iter(results.values()))["rules_and_links"]
    lines.append(f"\n  For reference, rules + links alone: recall {_pct(base['recall']).strip()}, "
                 f"false-positive rate {_pct(base['false_positive_rate']).strip()}")
    return "\n".join(lines)


# --- running -----------------------------------------------------------------


def run_model(rows: list[dict], judge: CachedJudge, base_scores: list[float]) -> tuple[list, list, list]:
    llm_scores: list[float | None] = []
    latencies: list[float] = []
    detail = []
    for index, row in enumerate(rows, start=1):
        result = judge(row["text"])
        llm_scores.append(result.score if result else None)
        if result and result.latency_s:
            latencies.append(result.latency_s)
        detail.append({"id": row["id"], "llm_score": result.score if result else None,
                       "llm_type": result.scam_type if result else None,
                       "llm_reasons": result.reasons if result else None})
        if index % 10 == 0 or index == len(rows):
            print(f"    {index}/{len(rows)}", file=sys.stderr, flush=True)
    return llm_scores, latencies, detail


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare local AI models on the dev set.")
    parser.add_argument("--models", nargs="+", default=DEFAULT_MODELS)
    parser.add_argument("--limit", type=int, help="only the first N dev messages (quick test)")
    parser.add_argument("--no-cache", action="store_true", help="ignore saved answers")
    parser.add_argument("--errors", action="store_true", help="list the messages each model got wrong")
    parser.add_argument("--data", type=Path, default=DEFAULT_PATH, help="CSV file of messages")
    parser.add_argument("--out", help="results file (default: named after the data file)")
    args = parser.parse_args(argv)

    rows = load_rows(args.data)
    problems = validate(rows)
    if problems:
        print(f"{args.data} has problems, fix them first:\n  " + "\n  ".join(problems))
        return 1
    rows = [r for r in rows if r["split"] == "dev"]
    if args.limit:
        rows = rows[: args.limit]

    base_env = config_from_env()
    pulled = list_models(base_env)
    if pulled is None:
        print("Ollama is not running (or OLLAMA_HOST is not a local address).\n"
              "Install it from https://ollama.com, start it, then run this again.")
        return 1

    # Rules + links only, computed once.
    base_scores = [analyze(r["text"], judge=None).score for r in rows]

    results: dict[str, dict] = {}
    per_message: dict[str, list] = {}
    for model in args.models:
        if not model_is_pulled(model, pulled):
            print(f"Skipping {model}: not pulled. Run:  ollama pull {model}")
            continue
        print(f"Running {model} on {len(rows)} messages (the first call loads the model)...", file=sys.stderr)
        config = LlmConfig(enabled=True, model=model, host=base_env.host,
                           timeout=max(base_env.timeout, 60.0), allow_remote=base_env.allow_remote)
        judge = CachedJudge(config, use_cache=not args.no_cache)
        try:
            llm_scores, latencies, detail = run_model(rows, judge, base_scores)
        except KeyboardInterrupt:
            print("\nStopped. Saved answers are kept; run again to continue.", file=sys.stderr)
            return 130
        results[model] = summarize_model(rows, base_scores, llm_scores, latencies)
        per_message[model] = detail
        print(f"    {judge.hits} from cache, {judge.failures} without a usable answer", file=sys.stderr)

        if args.errors:
            print(f"\n{model}: mistakes when used alone")
            for row, s in zip(rows, llm_scores):
                flag = row["label"] in ("scam", "suspicious")
                flagged = s is not None and s >= SUSPICIOUS_THRESHOLD
                if flag != flagged:
                    kind = "MISS" if flag else "FALSE ALARM"
                    shown = "none" if s is None else f"{s:.2f}"
                    print(f"  {kind:<11} {row['id']} score {shown}  {row['text'][:80]}")

    if not results:
        print("No model was run.")
        return 1

    out = Path(args.out) if args.out else default_out(args.data)
    print(format_table(results, "Dev set" if args.data.resolve() == DEFAULT_PATH.resolve() else args.data.name))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({
        "split": "dev", "data": args.data.name, "messages": len(rows),
        "base_scores": {r["id"]: b for r, b in zip(rows, base_scores)},
        "summary": results, "per_message": per_message,
    }, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nsaved to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
