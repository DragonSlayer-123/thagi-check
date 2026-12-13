"""Compare score fusion with "just take the highest score", using saved model answers.

    python eval/fusion_report.py
    python eval/fusion_report.py --results eval/results/llm_compare_fresh_messages.json

compare_models.py saves every model answer, so this needs no model and no Ollama.
The rules and the link checker are run again, so the numbers follow your current
code. Dev rows only.

  flagged       verdict is "suspicious" or "likely_scam"
  likely scam   verdict is "likely_scam", the stronger claim

A scam should be flagged, ideally as likely scam. A legit message should not be
flagged, and calling it a likely scam is the worse mistake.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.llm import LlmResult  # noqa: E402
from app.pipeline import analyze  # noqa: E402
from app.scoring import verdict_for  # noqa: E402
from eval.check_data import load_rows  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RESULTS = ROOT / "eval" / "results" / "llm_compare_dev.json"
DEFAULT_MODEL = "llama3.1:8b"


def tally(rows: list[dict], verdicts: list[str]) -> dict:
    """Count flagged and likely-scam verdicts, separately for scams and legit messages."""
    out = {"scams": 0, "scams_flagged": 0, "scams_likely": 0,
           "legit": 0, "legit_flagged": 0, "legit_likely": 0}
    for row, verdict in zip(rows, verdicts):
        group = "legit" if row["label"] == "legit" else "scams"
        out[group] += 1
        out[f"{group}_flagged"] += verdict != "no_red_flags"
        out[f"{group}_likely"] += verdict == "likely_scam"
    return out


def replay(rows: list[dict], answers: dict[str, dict], model: str = DEFAULT_MODEL) -> tuple[list[str], list[str]]:
    """Verdicts for each row as (highest score wins, the app's fusion)."""
    highest, fused = [], []
    for row in rows:
        saved = answers.get(row["id"])
        ai = None
        if saved and saved["llm_score"] is not None:
            ai = LlmResult(saved["llm_score"], saved["llm_type"], saved["llm_reasons"], model)
        result = analyze(row["text"], judge=lambda _text: ai)
        engines = result.engines
        highest.append(verdict_for(max(engines.rules or 0.0, engines.url or 0.0, engines.llm or 0.0)))
        fused.append(result.verdict)
    return highest, fused


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare score fusion with taking the highest score.")
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS, help="file saved by compare_models.py")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    args = parser.parse_args(argv)

    if not args.results.exists():
        print(f"{args.results} not found. Run eval/compare_models.py first.")
        return 1
    saved = json.loads(args.results.read_text(encoding="utf-8"))
    if args.model not in saved.get("per_message", {}):
        print(f"No saved answers for {args.model} in {args.results}.")
        return 1
    answers = {item["id"]: item for item in saved["per_message"][args.model]}
    data = ROOT / "data" / saved.get("data", "messages.csv")
    rows = [r for r in load_rows(data) if r["split"] == "dev" and r["id"] in answers]

    highest, fused = (tally(rows, verdicts) for verdicts in replay(rows, answers, args.model))
    print(f"{data.name}, {len(rows)} messages, {args.model}\n")
    print(f"  {'':<28}{'highest score':>16}{'fusion':>12}")
    for label, group, key in (
        ("Scams flagged", "scams", "scams_flagged"),
        ("Scams called likely scam", "scams", "scams_likely"),
        ("Legit flagged", "legit", "legit_flagged"),
        ("Legit called likely scam", "legit", "legit_likely"),
    ):
        cells = [f"{t[key]}/{t[group]}" for t in (highest, fused)]
        print(f"  {label:<28}{cells[0]:>16}{cells[1]:>12}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
