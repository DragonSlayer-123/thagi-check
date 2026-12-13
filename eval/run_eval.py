"""Accuracy report for Thagi Check.

Run it from the project folder:

    python eval/run_eval.py                    # dev set, whole app
    python eval/run_eval.py --engine rules     # dev set, rules only
    python eval/run_eval.py --model llama3.1:8b  # add the local AI judge (needs Ollama)
    python eval/run_eval.py --model llama3.1:8b --engine llm   # the AI judge alone
    python eval/run_eval.py --errors           # also list every mistake
    python eval/run_eval.py --out eval/results/my_run.json

The dev set is the only set you tune on. The locked test set is refused unless
you pass --final, and you should do that once, after the rules and weights
are frozen. Never change a rule after looking at a test-set result.

What the numbers mean
---------------------
A message is "flagged" when the verdict is "suspicious" or "likely_scam".
Messages labelled scam or suspicious should be flagged. Messages labelled legit
should not be.

  precision  of the messages we flagged, how many really were scams
  recall     of the real scams, how many we flagged
  FPR        false-positive rate: of the legit messages, how many we flagged

Only the standard library is used here, apart from the app itself.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Callable

# Allow "python eval/run_eval.py" from the project folder without installing anything.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.pipeline import analyze  # noqa: E402
from app.scoring import verdict_for  # noqa: E402
from eval.check_data import load_rows, validate  # noqa: E402

VERDICTS = ["likely_scam", "suspicious", "no_red_flags"]
LABELS = ["scam", "suspicious", "legit"]
ENGINES = ["all", "rules", "url", "llm"]


# --- predicting --------------------------------------------------------------


def predict(text: str, engine: str = "all", judge=None) -> dict:
    """Run the app on one message and return verdict, score and scam type.

    judge=None means no AI judge. Pass a callable to include it.
    """
    result = analyze(text, judge=judge)
    if engine == "rules":
        score = result.engines.rules or 0.0
    elif engine == "url":
        score = result.engines.url or 0.0
    elif engine == "llm":
        score = result.engines.llm or 0.0
    else:
        score = result.score
    verdict = verdict_for(score)
    return {
        "verdict": verdict,
        "score": round(score, 3),
        "scam_type": result.scam_type if verdict != "no_red_flags" else "none",
    }


# --- metrics (pure functions, easy to test) ----------------------------------


def _ratio(num: int, den: int) -> float | None:
    return None if den == 0 else num / den


def _detection(records: list[dict]) -> dict:
    tp = fp = fn = tn = 0
    for rec in records:
        should_flag = rec["label"] in ("scam", "suspicious")
        flagged = rec["verdict"] != "no_red_flags"
        if should_flag and flagged:
            tp += 1
        elif should_flag:
            fn += 1
        elif flagged:
            fp += 1
        else:
            tn += 1
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = None
    if precision is not None and recall is not None and precision + recall > 0:
        f1 = 2 * precision * recall / (precision + recall)
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "false_positive_rate": _ratio(fp, fp + tn),
    }


def compute_metrics(records: list[dict]) -> dict:
    """records: dicts with label, language, scam_type (true), verdict, predicted_type."""
    confusion = {label: Counter() for label in LABELS}
    for rec in records:
        confusion[rec["label"]][rec["verdict"]] += 1

    scams = [r for r in records if r["label"] == "scam"]
    caught = [r for r in scams if r["verdict"] != "no_red_flags"]
    type_ok = sum(1 for r in caught if r["predicted_type"] == r["scam_type"])

    by_language = {
        lang: _detection([r for r in records if r["language"] == lang])
        for lang in sorted({r["language"] for r in records})
    }
    by_scam_type = {}
    for scam_type in sorted({r["scam_type"] for r in records if r["label"] == "scam"}):
        rows = [r for r in records if r["label"] == "scam" and r["scam_type"] == scam_type]
        by_scam_type[scam_type] = {
            "messages": len(rows),
            "flagged": sum(1 for r in rows if r["verdict"] != "no_red_flags"),
            "likely_scam": sum(1 for r in rows if r["verdict"] == "likely_scam"),
        }

    return {
        "messages": len(records),
        "detection": _detection(records),
        "scam_recall_as_likely_scam": _ratio(
            sum(1 for r in scams if r["verdict"] == "likely_scam"), len(scams)
        ),
        "legit_called_likely_scam": sum(
            1 for r in records if r["label"] == "legit" and r["verdict"] == "likely_scam"
        ),
        "scam_type_accuracy_among_caught": _ratio(type_ok, len(caught)),
        "confusion": {label: {v: confusion[label][v] for v in VERDICTS} for label in LABELS},
        "by_language": by_language,
        "by_scam_type": by_scam_type,
    }


def find_errors(records: list[dict]) -> list[dict]:
    """Misses (should be flagged, was not) and false alarms (legit, was flagged)."""
    errors = []
    for rec in records:
        flagged = rec["verdict"] != "no_red_flags"
        if rec["label"] in ("scam", "suspicious") and not flagged:
            errors.append({**rec, "kind": "MISS"})
        elif rec["label"] == "legit" and flagged:
            errors.append({**rec, "kind": "FALSE ALARM"})
    return errors


def evaluate(rows: list[dict], engine: str = "all",
             predictor: Callable[[str, str], dict] = predict) -> list[dict]:
    records = []
    for row in rows:
        pred = predictor(row["text"], engine)
        records.append({
            "id": row["id"], "text": row["text"], "language": row["language"],
            "label": row["label"], "scam_type": row["scam_type"], "split": row["split"],
            "verdict": pred["verdict"], "score": pred["score"], "predicted_type": pred["scam_type"],
        })
    return records


# --- printing ----------------------------------------------------------------


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:5.1f}%"


def format_report(metrics: dict, split: str, engine: str) -> str:
    d = metrics["detection"]
    lines = [
        f"Thagi Check evaluation: split={split}, engine={engine}, messages={metrics['messages']}",
        "",
        "Flagged = suspicious or likely_scam. Should be flagged = labelled scam or suspicious.",
        f"  precision            {_pct(d['precision'])}   ({d['tp']} of {d['tp'] + d['fp']} flagged were real)",
        f"  recall               {_pct(d['recall'])}   ({d['tp']} of {d['tp'] + d['fn']} real scams flagged)",
        f"  F1                   {_pct(d['f1'])}",
        f"  false-positive rate  {_pct(d['false_positive_rate'])}   ({d['fp']} of {d['fp'] + d['tn']} legit flagged)",
        "",
        f"  scams called 'likely_scam' (not just suspicious): {_pct(metrics['scam_recall_as_likely_scam'])}",
        f"  legit messages called 'likely_scam' (worst mistake): {metrics['legit_called_likely_scam']}",
        f"  scam type right, among scams caught:              {_pct(metrics['scam_type_accuracy_among_caught'])}",
        "",
        "Verdict by true label (rows = true label):",
        "                  " + "".join(f"{v:>14}" for v in VERDICTS),
    ]
    for label in LABELS:
        lines.append(f"  {label:<14}" + "".join(f"{metrics['confusion'][label][v]:>14}" for v in VERDICTS))
    lines += ["", "By language:"]
    for lang, m in metrics["by_language"].items():
        lines.append(
            f"  {lang:<4} recall {_pct(m['recall'])}  FPR {_pct(m['false_positive_rate'])}  "
            f"(tp {m['tp']} fn {m['fn']} fp {m['fp']} tn {m['tn']})"
        )
    lines += ["", "By scam type (messages labelled scam):"]
    for scam_type, m in metrics["by_scam_type"].items():
        lines.append(
            f"  {scam_type:<16} flagged {m['flagged']}/{m['messages']}   likely_scam {m['likely_scam']}/{m['messages']}"
        )
    return "\n".join(lines)


def format_errors(errors: list[dict]) -> str:
    if not errors:
        return "No mistakes."
    lines = [f"{len(errors)} mistake(s):"]
    for err in errors:
        text = err["text"] if len(err["text"]) <= 90 else err["text"][:87] + "..."
        lines.append(
            f"  {err['kind']:<11} {err['id']}  label={err['label']}/{err['scam_type']}  "
            f"got {err['verdict']} {err['score']:.2f} ({err['predicted_type']})  {text}"
        )
    return "\n".join(lines)


# --- command line ------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Accuracy report for Thagi Check.")
    parser.add_argument("--split", choices=["dev", "test"], default="dev")
    parser.add_argument("--engine", choices=ENGINES, default="all")
    parser.add_argument("--model", help="turn on the local AI judge with this Ollama model, e.g. llama3.1:8b")
    parser.add_argument("--errors", action="store_true", help="list every mistake")
    parser.add_argument("--out", help="also save the numbers as JSON to this path")
    parser.add_argument("--final", action="store_true",
                        help="required to run the locked test set. Do this once, at the very end.")
    args = parser.parse_args(argv)

    if args.split == "test" and not args.final:
        print("The test set is locked. Tuning on it makes the final numbers meaningless.\n"
              "Run it once, after everything is frozen:\n"
              "    python eval/run_eval.py --split test --final")
        return 2

    rows = load_rows()
    problems = validate(rows)
    if problems:
        print("data/messages.csv has problems, fix them first:\n  " + "\n  ".join(problems))
        return 1

    judge = None
    if args.model:
        from app.llm import LlmConfig, config_from_env, status
        from eval.llm_cache import CachedJudge

        env = config_from_env()
        config = LlmConfig(enabled=True, model=args.model, host=env.host, timeout=env.timeout,
                           allow_remote=env.allow_remote)
        info = status(config)
        if not info["available"]:
            print(f"The AI judge is not ready: {info['reason']}")
            return 1
        judge = CachedJudge(config)
    elif args.engine == "llm":
        print("--engine llm needs --model, for example: --model llama3.1:8b")
        return 1

    selected = [row for row in rows if row["split"] == args.split]
    records = evaluate(selected, args.engine, predictor=lambda text, engine: predict(text, engine, judge))
    metrics = compute_metrics(records)

    if args.split == "test":
        print("FINAL RUN ON THE LOCKED TEST SET. Do not change any rule after this.\n")
    label = args.engine + (f" + {args.model}" if args.model else "")
    print(format_report(metrics, args.split, label))
    if judge is not None:
        print(f"\nAI judge: {judge.calls} messages, {judge.hits} from the saved cache, {judge.failures} with no usable answer")
    if args.errors:
        print("\n" + format_errors(find_errors(records)))
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"split": args.split, "engine": args.engine, "metrics": metrics},
                                  indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nsaved to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
