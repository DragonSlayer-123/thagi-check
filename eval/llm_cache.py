"""A judge that remembers its answers on disk.

Running a model over the whole dev set takes minutes. With this cache, every
later run (new fusion weights, a new threshold, a report) reuses the saved
answers and finishes in a second. The cache key includes the model name, the
prompt version and the exact message, so changing the model or the prompt
never reuses an old answer.

Only good answers are saved. A failed call (Ollama busy, bad JSON) is tried
again next time.

Cache files live in eval/cache/ and are ignored by git.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from app.llm import PROMPT_VERSION, LlmConfig, LlmResult, judge

CACHE_DIR = Path(__file__).resolve().parent / "cache"


def _key(model: str, text: str) -> str:
    return hashlib.sha256(f"{PROMPT_VERSION}\n{model}\n{text}".encode("utf-8")).hexdigest()


def _file_for(model: str, cache_dir: Path) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", model)
    return cache_dir / f"llm_{safe}.jsonl"


class CachedJudge:
    """Callable like app.llm.judge, with a disk cache. Counts what it did."""

    def __init__(self, config: LlmConfig, cache_dir: Path | None = None, use_cache: bool = True,
                 inner=judge) -> None:
        self.config = config
        self.use_cache = use_cache
        self._inner = inner
        self._path = _file_for(config.model, cache_dir or CACHE_DIR)
        self._store: dict[str, dict] = {}
        self.calls = self.hits = self.failures = 0
        if use_cache and self._path.exists():
            for line in self._path.read_text(encoding="utf-8").splitlines():
                try:
                    entry = json.loads(line)
                    self._store[entry["key"]] = entry["result"]
                except (ValueError, KeyError):
                    continue          # a damaged line is skipped, never fatal

    def __call__(self, text: str) -> LlmResult | None:
        self.calls += 1
        key = _key(self.config.model, text)
        if self.use_cache and key in self._store:
            self.hits += 1
            return LlmResult(model=self.config.model, **self._store[key])

        result = self._inner(text, self.config)
        if result is None:
            self.failures += 1
            return None
        record = {"score": result.score, "scam_type": result.scam_type,
                  "reasons": result.reasons, "latency_s": result.latency_s}
        if self.use_cache:
            self._store[key] = record
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with open(self._path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps({"key": key, "result": record}, ensure_ascii=False) + "\n")
        return result
