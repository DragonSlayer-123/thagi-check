"""Link checker for Thagi Check (v1).

Looks only at the text of a link. It never opens the link, never makes a
network request and never looks up the domain, so it is fast, works offline
and cannot send anything about the user's message to anyone.

For each link it raises flags such as "brand_lookalike" (a fake eSewa or Khalti
address), "url_shortener", "apk_download" or "ip_address_host". Each flag has a
weight. Weights are combined with a noisy-OR, so one weak flag stays low and
several flags together climb quickly:

    score = 1 - (1 - w1) * (1 - w2) * ...

A link with no flags scores 0.0. That means "no red flags found in the link
text", not "the link is safe".

The weights and the lists below are starting values. Tune them on the dev set
only, never on the locked test set.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

# --- flag weights ------------------------------------------------------------

WEIGHTS: dict[str, float] = {
    "apk_download": 0.85,
    "brand_lookalike": 0.80,
    "userinfo_trick": 0.80,
    "ip_address_host": 0.65,
    "brand_in_path": 0.50,
    "brand_typo": 0.50,
    "punycode": 0.50,
    "suspicious_tld": 0.40,
    "free_hosting": 0.40,
    "url_shortener": 0.35,
    "scam_words_in_host": 0.35,
    "many_hyphens": 0.30,
    "scam_words_in_path": 0.20,
    "plain_http": 0.10,
}

# --- lists (starter lists, extend them as the dev set shows gaps) ------------

# Link shorteners hide the real destination.
URL_SHORTENERS = frozenset(
    """
    bit.ly tinyurl.com t.co is.gd cutt.ly rb.gy shorturl.at tiny.cc ow.ly
    goo.gl rebrand.ly s.id buff.ly t.ly v.gd shorte.st bl.ink lnkd.in
    """.split()
)

# Endings that are cheap to register and are common in throwaway scam sites.
# Plenty of honest sites use some of them too, so the weight is only medium.
SUSPICIOUS_TLDS = frozenset(
    """
    top xyz click icu vip tk ml ga cf gq cc link work support help online site
    club buzz rest fit cam monster sbs cyou
    """.split()
)

# Free hosting where throwaway phishing pages often live.
FREE_HOSTING = frozenset(
    """
    000webhostapp.com weebly.com wixsite.com blogspot.com netlify.app
    vercel.app pages.dev github.io firebaseapp.com web.app glitch.me
    ngrok.io ngrok-free.app herokuapp.com
    """.split()
)

# Two-part endings, so "esewa.com.np" is read as one registered name.
_SECOND_LEVEL_SUFFIXES = frozenset(
    "com.np org.np net.np gov.np edu.np mil.np co.uk org.uk com.au co.in".split()
)

# Words scam links like to carry in the host or path.
_SCAM_WORDS = (
    "login", "signin", "verify", "verification", "kyc", "update", "secure",
    "claim", "prize", "reward", "bonus", "redeem", "refund", "unlock",
    "suspend", "reactivate", "otp", "winner", "lucky", "gift", "customs",
    "redeliver", "redelivery",
)

# Brands scammers imitate. display name -> (look-alike keywords, official domains).
# A keyword of 5+ letters is matched anywhere in the link name. A shorter keyword
# must be a whole word between hyphens or dots ("fb-gift.top" yes, "fbi.top" no).
# The official domains are a starter list: check them against each company's own
# site before you rely on them, and add more as you need them.
BRANDS: dict[str, tuple[tuple[str, ...], frozenset[str]]] = {
    "eSewa": (("esewa",), frozenset({"esewa.com.np"})),
    "Khalti": (("khalti",), frozenset({"khalti.com"})),
    "IME Pay": (("imepay",), frozenset({"imepay.com.np"})),
    "Fonepay": (("fonepay",), frozenset({"fonepay.com"})),
    "connectIPS": (("connectips",), frozenset({"connectips.com"})),
    "Daraz": (("daraz",), frozenset({"daraz.com.np", "daraz.com"})),
    "Hamro Bazar": (("hamrobazar", "hamrobazaar"), frozenset({"hamrobazaar.com", "hamrobazar.com"})),
    "SastoDeal": (("sastodeal",), frozenset({"sastodeal.com"})),
    "Ncell": (("ncell",), frozenset({"ncell.com.np", "ncell.axiata.com"})),
    "Nepal Telecom": (("nepaltelecom", "ntc"), frozenset({"ntc.net.np"})),
    "Nepal Bank": (("nepalbank",), frozenset({"nepalbank.com.np"})),
    "Nabil Bank": (("nabilbank", "nabil"), frozenset({"nabilbank.com"})),
    "NIC Asia Bank": (("nicasia",), frozenset({"nicasiabank.com"})),
    "Global IME Bank": (("globalime",), frozenset({"globalimebank.com"})),
    "Nepal Rastra Bank": (("nrb",), frozenset({"nrb.org.np"})),
    "Nepal Police": (("nepalpolice",), frozenset({"nepalpolice.gov.np"})),
    "Facebook": (("facebook", "fb"), frozenset({"facebook.com", "fb.com", "fb.me"})),
    "WhatsApp": (("whatsapp",), frozenset({"whatsapp.com", "wa.me"})),
}

# Big platforms where a link may honestly mention a brand in its path, for example
# a Facebook page or a Play Store listing. No "brand in path" flag for these.
TRUSTED_PLATFORMS = frozenset(
    """
    google.com youtube.com wikipedia.org instagram.com linkedin.com twitter.com
    x.com play.google.com apps.apple.com microsoft.com apple.com
    """.split()
)

_LEET_TABLES = (
    str.maketrans("0134578", "oleastb"),  # 1 -> l
    str.maketrans("0134578", "oieastb"),  # 1 -> i
)

# --- result object -----------------------------------------------------------


@dataclass
class LinkFinding:
    url: str
    host: str = ""
    flags: list[str] = field(default_factory=list)
    score: float = 0.0
    reasons: list[str] = field(default_factory=list)


# --- helpers -----------------------------------------------------------------


def _split(url: str) -> tuple[str, str, str, bool, bool]:
    """Return (host, path_and_query, scheme, had_userinfo, ok). Never raises."""
    raw = url.strip()
    try:
        had_scheme = re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", raw) is not None
        parts = urlsplit(raw if had_scheme else "//" + raw)
        host = (parts.hostname or "").lower().rstrip(".")
        scheme = parts.scheme.lower() if had_scheme else ""
        had_userinfo = "@" in parts.netloc
        path = unquote(parts.path + ("?" + parts.query if parts.query else ""))
        return host, path.lower(), scheme, had_userinfo, bool(host)
    except ValueError:
        return "", "", "", False, False


def registered_domain(host: str) -> str:
    """Rough registered name: last two labels, or three for names like x.com.np."""
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _SECOND_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _tld(host: str) -> str:
    return host.rsplit(".", 1)[-1] if "." in host else ""


def _is_ip_like(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # Single-number or hex forms such as 3232235777 or 0xC0A80001.
    return bool(re.fullmatch(r"\d{8,10}|0x[0-9a-f]{6,8}", host))


def _is_this_computer(host: str) -> bool:
    """True for addresses that only reach the reader's own device."""
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


def _is_official(host: str, official: frozenset[str]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in official)


def _edit_distance_is_one(a: str, b: str) -> bool:
    """True if a and b differ by exactly one insert, delete or swap-in-place."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    return any(long_[:i] + long_[i + 1:] == short for i in range(len(long_)))


def _name_part(host: str) -> str:
    """The host without its ending, e.g. 'esewa-kyc-verify.top' -> 'esewa-kyc-verify'."""
    labels = host.split(".")
    suffix_len = 2 if ".".join(labels[-2:]) in _SECOND_LEVEL_SUFFIXES else 1
    return ".".join(labels[:-suffix_len]) if len(labels) > suffix_len else host


def _brand_hit(name: str, keywords: tuple[str, ...]) -> bool:
    """Does the link name contain one of the brand's keywords?"""
    tokens = re.split(r"[.\-]", name)
    for table in (None, *_LEET_TABLES):
        # "cancellation" contains "ncell" but has nothing to do with Ncell.
        compact = name.replace("-", "").replace(".", "").replace("cancel", " ")
        toks = tokens
        if table is not None:
            compact = compact.translate(table)
            toks = [t.translate(table) for t in tokens]
        for word in keywords:
            if len(word) >= 5 and word in compact:
                return True
            if len(word) < 5 and word in toks:
                return True
    return False


def _has_scam_word(text: str) -> bool:
    """Short words (kyc, otp, gift) must stand alone; longer ones may sit inside a word."""
    tokens = re.split(r"[^a-z0-9]+", text)
    return any(
        (word in tokens) if len(word) <= 4 else (word in text)
        for word in _SCAM_WORDS
    )


def _brand_typo(name: str, keywords: tuple[str, ...]) -> bool:
    tokens = [t for t in re.split(r"[.\-]", name) if len(t) >= 5]
    return any(
        _edit_distance_is_one(token, word)
        for word in keywords
        if len(word) >= 5
        for token in tokens
    )


# --- main entry points -------------------------------------------------------


def check_url(url: str) -> LinkFinding:
    """Analyse one link. Never raises, whatever the input looks like."""
    host, path, scheme, had_userinfo, ok = _split(url)
    finding = LinkFinding(url=url, host=host)
    if not ok or _is_this_computer(host):   # it cannot lead to anyone else's site
        return finding

    flags: list[str] = []
    reasons: list[str] = []

    def raise_flag(flag: str, reason: str) -> None:
        if flag not in flags:
            flags.append(flag)
            reasons.append(reason)

    reg = registered_domain(host)
    name = _name_part(host)

    # Where does the link really go?
    if had_userinfo:
        raise_flag(
            "userinfo_trick",
            f"The link has an '@' in it, a trick that makes it look like one site while "
            f"it really opens {host}.",
        )
    if _is_ip_like(host):
        raise_flag("ip_address_host", "The link uses a number address instead of a normal website name.")
    if host.startswith("xn--") or ".xn--" in host:
        raise_flag("punycode", "The link name uses disguised look-alike characters.")
    if host in URL_SHORTENERS or reg in URL_SHORTENERS:
        raise_flag("url_shortener", "It is a shortened link, so you cannot see where it really leads.")

    # Is it pretending to be a known brand?
    if not _is_ip_like(host):
        on_known_site = reg in TRUSTED_PLATFORMS or host in TRUSTED_PLATFORMS or any(
            _is_official(host, official) for _, official in BRANDS.values()
        )
        path_compact = re.sub(r"[^a-z0-9]", "", path)
        for brand, (keywords, official) in BRANDS.items():
            if _is_official(host, official):
                continue
            if _brand_hit(name, keywords):
                raise_flag(
                    "brand_lookalike",
                    f"The link name mentions {brand}, but {reg} is not an official {brand} address.",
                )
                break
            if _brand_typo(name, keywords):
                raise_flag(
                    "brand_typo",
                    f"The link name looks like a misspelling of {brand}, but {reg} is not an official address.",
                )
                break
            if not on_known_site and any(len(k) >= 5 and k in path_compact for k in keywords):
                raise_flag(
                    "brand_in_path",
                    f"The link mentions {brand} in its path, but it is hosted on {reg}, not on {brand}'s own site.",
                )
                break

    # How the address is built.
    if _tld(host) in SUSPICIOUS_TLDS and not _is_ip_like(host):
        raise_flag("suspicious_tld", f"The ending '.{_tld(host)}' is common on throwaway scam sites.")
    if reg in FREE_HOSTING or any(host.endswith("." + h) for h in FREE_HOSTING):
        raise_flag("free_hosting", "The page sits on a free hosting service that scam pages often use.")
    if host.removeprefix("xn--").count("-") >= 3:
        raise_flag("many_hyphens", "The link name is stuffed with hyphens, a common look-alike pattern.")

    # What it asks for.
    if path.split("?", 1)[0].endswith(".apk") or _tld(host) == "apk":
        raise_flag("apk_download", "The link downloads an app file (.apk) outside the official app store.")
    if _has_scam_word(name):
        raise_flag("scam_words_in_host", "The link name contains words scammers like, such as verify, claim or login.")
    elif _has_scam_word(path):
        raise_flag("scam_words_in_path", "The link path asks you to log in, verify or claim something.")
    if scheme == "http":
        raise_flag("plain_http", "The link does not use a secure (https) connection.")

    keep = 1.0
    for flag in flags:
        keep *= 1.0 - WEIGHTS[flag]
    finding.flags = flags
    finding.reasons = reasons
    finding.score = round(1.0 - keep, 3)
    return finding


def check_urls(urls: list[str]) -> list[LinkFinding]:
    return [check_url(url) for url in urls]


def url_engine_score(findings: list[LinkFinding]) -> float | None:
    """Score for the whole message: the riskiest link. None if there are no links."""
    if not findings:
        return None
    return max(finding.score for finding in findings)
