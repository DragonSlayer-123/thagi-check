"""Text normalizer for Thagi Check.

Turns a raw message into a clean, comparable form so the rule engine, link
checker and LLM all see the same thing. It handles three kinds of text:
Devanagari Nepali, Romanized Nepali (Nepali written in English letters) and
English.

Nothing here decides whether a message is a scam. It only cleans the text,
guesses the language, pulls out links and notes tricks such as hidden
zero-width characters that scammers use to dodge keyword filters.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

# --- character classes -------------------------------------------------------

# Devanagari letters and marks, but not the danda (U+0964) / double danda (U+0965)
# or the Devanagari digits (U+0966-U+096F).
_DEV_WORD = r"[ऀ-ॣ०-ॿ]"
_DEVANAGARI_CHAR_RE = re.compile(_DEV_WORD)
_LATIN_LETTER_RE = re.compile(r"[a-z]")

_ZERO_WIDTH_RE = re.compile(r"[​‌‍⁠﻿]")
_WHITESPACE_RE = re.compile(r"\s+")

# An invisible character is only suspicious where normal writing never puts one.
# Nepali uses the joiners U+200C and U+200D (as in पुर्\u200dयाउन), and so do emoji.
_HIDDEN_IN_LATIN_RE = re.compile(r"[A-Za-z0-9][\u200b\u200c\u200d\u2060\ufeff]+(?=[A-Za-z0-9])")
_HIDDEN_IN_NEPALI_RE = re.compile(r"[\u0900-\u097f][\u200b\u2060]+(?=[\u0900-\u097f])")

_DEVANAGARI_DIGITS = str.maketrans("०१२३४५६७८९", "0123456789")

# --- links -------------------------------------------------------------------

_COMMON_TLDS = (
    "com|net|org|info|biz|xyz|top|click|link|online|site|shop|store|app|apk|"
    "live|vip|icu|club|work|support|help|cc|tk|ml|ga|cf|gq|ly|me|co|in|io|"
    "np|gov|edu|sbs|cyou|monster|pages\\.dev"
)

# Endings that are also everyday words ("well.Rest", "you.At"). These count as a
# link only when a path follows, as in "is.gd/abc".
_WORDLIKE_TLDS = "rest|fit|cam|buzz|dev|at|id|st|ink|gd|gy|gl"

# Links that start with http(s):// or www.
# Nepali is often written straight against a link, with no space before or after.
_URL_WITH_PREFIX_RE = re.compile(r"(?i)(?:\b|(?<=[\u0900-\u097f]))(?:https?://|www\.)[^\s<>\"'`]+")

# Bare links such as bit.ly/abc or esewa-verify.top/login. The lookbehind stops
# the match from starting in the middle of an email address or a longer word.
_URL_BARE_RE = re.compile(
    r"(?i)(?:(?<![@\w.\-/])|(?<=[\u0900-\u097f]))"
    r"[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)*"
    rf"\.(?:{_COMMON_TLDS})(?:\b|(?=[\u0900-\u097f]))"
    r"(?:/[^\s<>\"'`]*)?"
)
# The same, for word-like endings and number addresses, which need a path.
_URL_NEEDS_PATH_RE = re.compile(
    r"(?i)(?:(?<![@\w.\-/])|(?<=[\u0900-\u097f]))"
    r"(?:(?:\d{1,3}\.){3}\d{1,3}"
    r"|(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+"
    rf"(?:{_WORDLIKE_TLDS}))"
    r"(?::\d{1,5})?"
    r"/[^\s<>\"'`]+"
)

_TRAILING_PUNCTUATION = ".,;:!?)]}'\"।॥’”"
# A Nepali word stuck to the end of a link, such as the "मा" in "bit.ly/abcमा".
_GLUED_NEPALI_RE = re.compile(r"(?<=[A-Za-z0-9])[\u0900-\u097f]+$")

# --- Romanized Nepali --------------------------------------------------------

# Everyday Nepali words written in English letters. Chosen to avoid ordinary
# English words. Used only to tell Romanized Nepali apart from English.
_ROMAN_NEPALI_MARKERS = frozenset(
    """
    tapai tapailai tapaiko tapaiharu hajur hajurko hajurlai timi timro
    ma mero hamro uni usko yo tyo yaha tyaha ko ka ki lai bata dekhi sanga
    ra ani tara pani ra haru
    cha chha chhaina chaina xa xaina chhu chhau hunchha hunchhan hunuhunchha
    hunuhunxa hola hos hoina ho bhayo bhayeko bhaye bhane vane
    garnu garnuhos garnus garera gareko garne gardinchhu garnuparchha
    pathaunu pathaunuhos pathaunus pathaideu pathayeko pathauney
    parcha parne pardaina pugchha pugchhu pugyo aayo aayeko aauncha aunchha
    jaanuhos jannu janu aaja aja bholi hijo ghar dai didi bahini
    paisa paisaa rupaiya khata khatama kaam kam baaki baki dhanyabad namaskar
    badhai sasto mahango ramro naramro thik thikai pakkai turuntai
    natra nattra nabhaye nagarnuhos nabanaunu lyaunchhu bolirahechu bhannuhos
    kholnuhos halnuhos
    """.split()
)

# Common spelling variants of Romanized Nepali, mapped to one form. The rule
# engine can then match one spelling instead of many. Applied word by word,
# only to whole words.
_ROMAN_VARIANTS = {
    "xa": "cha",
    "chha": "cha",
    "xaina": "chaina",
    "chhaina": "chaina",
    "paisaa": "paisa",
    "pesa": "paisa",
    "tapaai": "tapai",
    "tapaain": "tapai",
    "hajoor": "hajur",
    "dhanyabaad": "dhanyabad",
    "dhanyawad": "dhanyabad",
    "turunta": "turuntai",
    "turunt": "turuntai",
    "aaja": "aja",
    "nattra": "natra",
    "pathaunus": "pathaunuhos",
}

_TOKEN_RE = re.compile(rf"{_DEV_WORD}+|[a-z0-9']+")


# --- result object -----------------------------------------------------------

@dataclass
class Normalized:
    """Everything the later stages need to know about one message."""

    original: str
    text: str                 # cleaned and lowercased, links kept as written
    text_no_urls: str         # links removed; Romanized spelling variants folded.
                              # This is the version the rules should read.
    language: str             # "ne", "rom", "en" or "unknown"
    urls: list[str] = field(default_factory=list)
    tokens: list[str] = field(default_factory=list)
    obfuscation_flags: list[str] = field(default_factory=list)


# --- helpers -----------------------------------------------------------------

def _clean_url(url: str) -> str:
    url = url.rstrip(_TRAILING_PUNCTUATION)
    return _GLUED_NEPALI_RE.sub("", url).rstrip(_TRAILING_PUNCTUATION)


def extract_urls(text: str) -> list[str]:
    """Return links found in text, in order, without duplicates."""
    found: list[tuple[int, int, str]] = []

    for match in _URL_WITH_PREFIX_RE.finditer(text):
        found.append((match.start(), match.end(), _clean_url(match.group())))

    covered = [(start, end) for start, end, _ in found]
    for pattern in (_URL_BARE_RE, _URL_NEEDS_PATH_RE):
        for match in pattern.finditer(text):
            if any(start <= match.start() < end for start, end in covered):
                continue
            covered.append((match.start(), match.end()))
            found.append((match.start(), match.end(), _clean_url(match.group())))

    found.sort(key=lambda item: item[0])
    urls: list[str] = []
    for _, _, url in found:
        if url and url not in urls:
            urls.append(url)
    return urls


def detect_language(text: str) -> str:
    """Guess "ne", "rom", "en" or "unknown" for already-normalized text.

    Pass text with the links removed, so the letters inside a link do not
    outvote the message itself.
    """
    dev = len(_DEVANAGARI_CHAR_RE.findall(text))
    latin = len(_LATIN_LETTER_RE.findall(text))
    if dev + latin == 0:
        return "unknown"
    if dev >= latin:
        return "ne"

    words = re.findall(r"[a-z']+", text)
    if not words:
        return "en"
    hits = [word for word in words if word in _ROMAN_NEPALI_MARKERS]
    if len(set(hits)) >= 2 and len(hits) / len(words) >= 0.15:
        return "rom"
    return "en"


def _fold_roman_variants(text: str) -> str:
    def swap(match: re.Match[str]) -> str:
        word = match.group()
        return _ROMAN_VARIANTS.get(word, word)

    return re.sub(r"[a-z']+", swap, text)


# --- main entry point --------------------------------------------------------

def normalize(raw: str) -> Normalized:
    """Clean a raw message and describe it. Never raises on odd input."""
    original = raw if isinstance(raw, str) else str(raw)
    flags: list[str] = []

    text = unicodedata.normalize("NFKC", original)

    if _HIDDEN_IN_LATIN_RE.search(text) or _HIDDEN_IN_NEPALI_RE.search(text):
        flags.append("zero_width_chars")
    text = _ZERO_WIDTH_RE.sub("", text)

    text = text.translate(_DEVANAGARI_DIGITS)
    text = text.lower()
    text = _WHITESPACE_RE.sub(" ", text).strip()

    urls = extract_urls(text)

    # Remove links first. The language guess should look at the message only,
    # and spelling variants must never change a link.
    text_no_urls = text
    for url in sorted(urls, key=len, reverse=True):
        text_no_urls = text_no_urls.replace(url, " ")
    text_no_urls = _WHITESPACE_RE.sub(" ", text_no_urls).strip()

    language = detect_language(text_no_urls)

    if language == "rom":
        text_no_urls = _fold_roman_variants(text_no_urls)

    tokens = _TOKEN_RE.findall(text_no_urls)

    return Normalized(
        original=original,
        text=text,
        text_no_urls=text_no_urls,
        language=language,
        urls=urls,
        tokens=tokens,
        obfuscation_flags=flags,
    )
