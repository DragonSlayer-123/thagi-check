"""Checks data/messages.csv and prints a summary.

Run from the project folder:

    python eval/check_data.py

It exits with an error if the file breaks the rules below, so you can run it
before every commit. It only uses the Python standard library.
"""
from __future__ import annotations

import csv
import sys
from collections import Counter
from pathlib import Path

COLUMNS = ["id", "text", "language", "label", "scam_type", "source", "split"]
LANGUAGES = {"en", "rom", "ne"}
LABELS = {"scam", "suspicious", "legit"}
SCAM_TYPES = {
    "otp_phishing", "fake_job", "lottery", "parcel",
    "shopping", "loan_investment", "other", "none",
}
SOURCES = {"written", "synthetic"}
SPLITS = {"dev", "test"}

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "data" / "messages.csv"


def load_rows(path: Path = DEFAULT_PATH) -> list[dict[str, str]]:
    # utf-8-sig reads files saved by Excel (with a BOM) and plain UTF-8.
    with open(path, encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def validate(rows: list[dict[str, str]]) -> list[str]:
    """Return a list of problems. An empty list means the data is valid."""
    problems: list[str] = []
    seen_ids: set[str] = set()
    seen_texts: dict[str, str] = {}

    if not rows:
        return ["the file has no rows"]

    missing = [c for c in COLUMNS if c not in rows[0]]
    if missing:
        return [f"missing columns: {', '.join(missing)}"]

    for row in rows:
        row_id = (row["id"] or "").strip()
        where = f"row {row_id or '?'}"

        if not row_id:
            problems.append("a row has no id")
        elif row_id in seen_ids:
            problems.append(f"{where}: duplicate id")
        seen_ids.add(row_id)

        text = (row["text"] or "").strip()
        if not text:
            problems.append(f"{where}: empty text")
        else:
            key = " ".join(text.lower().split())
            if key in seen_texts:
                problems.append(f"{where}: same text as {seen_texts[key]}")
            seen_texts[key] = row_id

        if row["language"] not in LANGUAGES:
            problems.append(f"{where}: language '{row['language']}' not in {sorted(LANGUAGES)}")
        if row["label"] not in LABELS:
            problems.append(f"{where}: label '{row['label']}' not in {sorted(LABELS)}")
        if row["scam_type"] not in SCAM_TYPES:
            problems.append(f"{where}: scam_type '{row['scam_type']}' not allowed")
        if row["source"] not in SOURCES:
            problems.append(f"{where}: source '{row['source']}' not in {sorted(SOURCES)}")
        if row["split"] not in SPLITS:
            problems.append(f"{where}: split '{row['split']}' not in {sorted(SPLITS)}")

        if row["label"] == "legit" and row["scam_type"] != "none":
            problems.append(f"{where}: legit messages must have scam_type 'none'")
        if row["label"] in {"scam", "suspicious"} and row["scam_type"] == "none":
            problems.append(f"{where}: {row['label']} messages need a scam_type")

    return problems


def summarize(rows: list[dict[str, str]]) -> str:
    def counts(column: str) -> str:
        counter = Counter(row[column] for row in rows)
        return ", ".join(f"{key}: {value}" for key, value in sorted(counter.items()))

    by_split_label = Counter((row["split"], row["label"]) for row in rows)
    split_lines = [
        f"    {split}: " + ", ".join(
            f"{label} {by_split_label[(split, label)]}" for label in sorted(LABELS)
        )
        for split in sorted(SPLITS)
    ]
    return "\n".join(
        [
            f"total messages: {len(rows)}",
            f"  by label:     {counts('label')}",
            f"  by language:  {counts('language')}",
            f"  by scam type: {counts('scam_type')}",
            f"  by source:    {counts('source')}",
            "  by split and label:",
            *split_lines,
        ]
    )


def main(argv: list[str]) -> int:
    path = Path(argv[1]) if len(argv) > 1 else DEFAULT_PATH
    rows = load_rows(path)
    problems = validate(rows)
    print(summarize(rows))
    if problems:
        print(f"\n{len(problems)} problem(s) found:")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print("\nOK: no problems found.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
