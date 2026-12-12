"""Rule engine for Thagi Check (v1, Dec 13).

Reads the cleaned message text and looks for the patterns scammers use: asks
for an OTP or PIN, fees to receive a prize or job, "pay first" shopping deals,
fake authority threats and so on. The patterns cover Devanagari Nepali,
Romanized Nepali and English in one list, because real messages mix them.

How a score is made
-------------------
Each rule that matches adds its weight. Weights are combined with a noisy-OR,
the same way the link checker does it:

    score = 1 - (1 - w1) * (1 - w2) * ...

One weak signal stays low. Several signals together climb fast. Every rule
counts once, however many times it matches.

Warnings are not requests
-------------------------
Real banks write "Never share your OTP". Before matching, sentences that warn
the reader are removed, so a warning is not mistaken for a request.

Rules only judge the text. The links in a message are judged by urlcheck.py.

Everything here is a starting set. The weights and patterns are tuned on the
dev set only, never on the locked test set.

Writing patterns: Latin patterns may use \\b. Devanagari patterns must not,
because Python does not treat Devanagari vowel signs as word characters.
Romanized text is already folded to one spelling by normalize.py (for example
"chha" becomes "cha" and "aaja" becomes "aja"), but a message that is mostly
English may not have been folded, so patterns allow both spellings.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.normalize import Normalized

# --- rule table --------------------------------------------------------------


@dataclass(frozen=True)
class Rule:
    id: str
    weight: float
    scam_type: str | None   # which scam type this evidence points to, if any
    reason: str             # plain-language reason shown to the user
    patterns: tuple[str, ...]


# A short helper so the table below stays readable.
def _r(id: str, weight: float, scam_type: str | None, reason: str, *patterns: str) -> Rule:
    return Rule(id, weight, scam_type, reason, patterns)


RULES: tuple[Rule, ...] = (
    # ---- asking for secrets (OTP / PIN / password / card details) ----
    _r(
        "credential_request", 0.65, "otp_phishing",
        "It asks you to send or enter an OTP, PIN, password or card details. Real banks and wallets never ask for these.",
        # English
        r"\b(send|share|tell|give|provide|enter|read out|read|reply with|submit|confirm|type|forward)\b[^.!?]{0,40}?"
        r"\b(otp|pin|password|passcode|cvv|cvc|verification code|security code|6[- ]?digit code|one[- ]time (password|code)|"
        r"card (number|details)|bank details|login details)\b",
        # Romanized Nepali
        r"\b(otp|pin|password|cvv|verification code|digit code|aa?yeko code)\b[^.!?]{0,30}?"
        r"\b(bhannuhos|pathaunuhos|pathaideu|halnuhos|dinuhos|bataunuhos|batau\w*|share garnuhos|bhanidinuhos)\b",
        r"\b(card|bank|khata)( ko)? (details|vivaran|bibaran)\b[^.!?]{0,20}\b(halnuhos|pathaunuhos|dinuhos)\b",
        # Devanagari Nepali
        r"(otp|ओटीपी|पिन|पासवर्ड|सीभीभी|कोड)[^।.!?]{0,30}(पठाउनुहोस्|हाल्नुहोस्|बताउनुहोस्|भन्नुहोस्|दिनुहोस्|राख्नुहोस्)",
    ),
    _r(
        "account_threat", 0.30, "otp_phishing",
        "It threatens that your account, wallet or SIM will be blocked, a pressure tactic used to make you act without thinking.",
        r"\b(will be|is being|has been|have been|are being|may be)\b[^.!?]{0,15}\b(suspended|blocked|closed|deactivated|locked|limited|restricted|terminated|frozen)\b",
        r"\b(account|wallet|sim|number|card)( is| has been)? (on hold|locked|suspended|limited|blocked)\b",
        r"\b(block|band|lock|suspend|deactivate|close|limit)\w*\s+(hune|hunchha|hunecha|hunxa|hudaichha)\b",
        r"(बन्द|ब्लक|लक|निष्क्रिय)\s*(हुनेछ|हुँदैछ|हुन्छ|हुने)",
    ),
    _r(
        "kyc_update_push", 0.25, "otp_phishing",
        "It pushes you to update or verify your KYC, a favourite excuse in wallet and bank phishing.",
        r"\bkyc\b[^.!?]{0,30}\b(update|verify|verification|expired|incomplete|pending)\b",
        r"\b(update|complete|verify|renew)\b[^.!?]{0,20}\bkyc\b",
        r"केवाईसी",
    ),
    _r(
        "caller_claims_authority", 0.25, "otp_phishing",
        "The sender claims to be bank or customer-care staff and asks you to act.",
        r"\b(i am|this is|calling from|ma)\b[^.!?]{0,25}\b(customer care|bank officer|bank staff|support team|call ?cent(er|re))\b",
        r"\b(bank ko officer|customer care bata|bolirahechu|bolirahechhu)\b",
        r"(ग्राहक सेवा|बैंकबाट बोल्दै)",
    ),

    # ---- paying money to get something ----
    _r(
        "advance_fee", 0.55, None,
        "It asks you to pay a fee, tax, deposit or charge first before you receive a prize, job, loan or parcel.",
        r"\b(pay|send|deposit|transfer|submit|remit)\b[^.!?]{0,40}?(?<!late )\b(fee|charge|tax|duty|fine|deposit|advance|insurance)\b",
        r"\b(registration|processing|clearance|handling|redelivery|delivery|customs|security|admin\w*|insurance|verification|refundable|release|courier|shipping) ?"
        r"(fee|charge|charges|deposit|duty|tax)\b",
        r"\b(fee|charge|shulka|tax|duty|deposit|advance|insurance|jarimana)\b[^.!?]{0,30}?"
        r"\b(pathaunuhos|pathauney|jamma garnuhos|deposit garnu\w*|halnuhos|transfer garnuhos|dinuhos|tirnuhos)\b",
        r"(शुल्क|कर|जरिवाना|धरौटी|अग्रिम|बीमा)[^।.!?]{0,30}(पठाउनुहोस्|तिर्नुहोस्|जम्मा गर्नुहोस्|तिर्न|जम्मा)",
    ),
    _r(
        "send_money_request", 0.40, None,
        "It tells you to send a set amount of money straight away.",
        r"\b(send|pay|transfer|deposit)\b[^.!?]{0,15}\brs\s?[\d,]{3,}",
        r"\brs\s?[\d,]{3,}[^.!?]{0,25}?\b(pathaunuhos|pathaideu|jamma garnuhos|deposit garnuhos|halnuhos|transfer garnuhos|lagaunuhos|invest garnuhos)\b",
        r"रु\s?[\d,]{3,}[^।.!?]{0,25}(पठाउनुहोस्|जम्मा गर्नुहोस्|तिर्नुहोस्|लगानी गर्नुहोस्)",
    ),
    _r(
        "advance_payment", 0.45, "shopping",
        "It wants full or half payment in advance, with no cash on delivery or returns, which is how fake online shops work.",
        r"\b(send|pay|transfer)\b[^.!?]{0,25}\b(half|full|100%|50%|whole)\b[^.!?]{0,25}\b(payment|amount|advance|first|upfront|in advance)\b",
        r"\b(half|full|100%) (payment|advance)\b[^.!?]{0,20}\b(first|in advance|upfront|before)\b",
        r"\bno cash on delivery\b|\bno returns?( policy)?\b|\bpay (100%|full) advance\b|\badvance payment\b",
        r"\b(pahile|aghi) (pura|puro|aadha|half) (paisa|daam)\b|\bpura paisa\b|\badvance (pathaunuhos|halnuhos|payment|rs)\b",
        r"\b(cash on delivery|cod|return policy|return) chha?ina\b|\bchaina\b[^.!?]{0,10}\bcash on delivery\b",
        r"(अग्रिम|पूरै पैसा|आधा पैसा)",
    ),
    _r(
        "too_cheap", 0.25, "shopping",
        "The price or discount looks too good to be true.",
        r"\b\d{2}% (off|discount)\b|\bflash sale\b|\bhalf price\b|\burgent sale\b|\blimited stock\b|\bbrand new\b[^.!?]{0,40}\bonly rs\b",
        r"\baadha daam\b|\bsasto\b[^.!?]{0,20}\b(sale|bikri)\b|\bbikri ma\b",
        r"(सस्तोमा|आधा दाम|केवल रु|बिक्रीमा)",
    ),

    # ---- prizes, jobs, loans, investments ----
    _r(
        "prize_claim", 0.55, "lottery",
        "It says you won a prize or lottery you never entered, a classic scam.",
        r"\b(you (have )?(just )?won|you are (a |the |today's )?(lucky )?winner|lucky (draw|user|visitor|winner)|raffle|jackpot|"
        r"selected as (the )?winner|mega (draw|raffle)|bumper draw)\b",
        r"\bclaim (your |the )?(prize|reward|gift|winnings)\b",
        r"\bcongratulations!?[^.!?]{0,40}\b(won|prize|reward|gift|iphone|selected)\b",
        r"\bjit(eko|nuhunchha|nuhuncha|nu hunchha)\b|\binaam\b|\bwinner hunu\w*|\bprize paau\w*",
        r"(जित्नुभयो|जित्यो|जित्नुभएको|इनाम|पुरस्कार|लक्की ड्र|बम्पर ड्र|ड्रमा परेको|ड्रमा छानिएको)",
    ),
    _r(
        "job_lure", 0.35, "fake_job",
        "It offers an easy or overseas job with big pay, often used to collect fees from job seekers.",
        r"\b(work from home|part[- ]time job|data entry|no experience (needed|required)|vacanc(y|ies)|overseas|placement|offer letter|"
        r"visa (processing|guarantee|free)|guaranteed visa|job offer|per task|task account|shortlisted)\b",
        r"\bearn\b[^.!?]{0,15}\brs\b[^.!?]{0,15}\b(per|a|daily|every) ?(day|task|hour|video)\b|\brs\s?[\d,]+ (per|a) day\b|\$\s?\d+ daily",
        r"\b(job (vacancy|offer|mauka|guarantee)|kaam garne mauka|kamaaunuhos|visa ra ticket free|telegram group|"
        r"(youtube )?video like|task complete|task unlock)\b",
        r"(कामदार चाहियो|भिसा|कमाउनुहोस्|घरबाटै[^।.!?]{0,20}काम|अनलाइन काम|रोजगारीको अवसर|विदेशमा रोजगार|मेडिकल)",
    ),
    _r(
        "investment_lure", 0.45, "loan_investment",
        "It promises guaranteed profit or doubled money, which no honest investment can promise.",
        r"\b(guaranteed (profit|return|income)s?|double your money|risk[- ]free|100% (safe|profit|bonus)|\d+% (profit|return|bonus|monthly)|"
        r"crypto|forex|trading (group|signal)|vip group|stock tips|invest in stocks|passive income)\b",
        r"\b(guarantee|ghyaranti)\w* ?(profit|nafa)|\bpaisa double\b|\bdouble (paisa|hunchha)\b|\bnafa ko guarantee\b|\bshare market ma[^.!?]{0,30}profit\b",
        r"(ग्यारेन्टी|दोब्बर|क्रिप्टो|शेयर बजार[^।.!?]{0,20}नाफा)",
    ),
    _r(
        "loan_lure", 0.40, "loan_investment",
        "It offers a loan with no documents or an instant approval, then asks for a fee.",
        r"\b(instant loan|loan (is |has been )?(approved|pre-approved)|pre-approved (personal )?loan|"
        r"loan[^.!?]{0,30}(without|no) (documents?|collateral)|(without|no) documents?|0% interest)\b",
        r"\b(loan (approve|paas)|bina (kagjat|documents?)|kagajat bina)\b",
        r"(ऋण[^।.!?]{0,30}(कागजात बिना|बिना कागजात)|कुनै कागजात बिना|तुरुन्त ऋण)",
    ),

    # ---- parcels and customs ----
    _r(
        "parcel_pretext", 0.35, "parcel",
        "It says a parcel is stuck, held at customs or could not be delivered, a common pretext to collect a fee or your details.",
        r"\b(parcel|package|courier|shipment|consignment|gift (box|parcel))\b[^.!?]{0,60}?"
        r"\b(held|detained|stuck|returned|return|could not be delivered|undelivered|customs|airport|depot|restricted|incomplete address|redeliver\w*|confirm delivery)\b",
        r"\bredeliver\w*|\bcustoms (notice|duty)\b",
        r"\b(parcel|package|courier|order|delivery|gift box)\b[^.!?]{0,40}?\b(atki\w*|customs|airport|return hunchha|fail bhayo|rokieko)\b",
        r"\baddress (update|confirm) garna\b",
        r"(पार्सल|प्याकेज|कुरियर)[^।.!?]{0,50}(रोकिएको|फिर्ता|अड्किएको|कस्टम|एयरपोर्ट|मिलेन|ठेगाना)",
    ),

    # ---- pretending to be authority, family or a refund office ----
    _r(
        "authority_threat", 0.45, "other",
        "It threatens fines, arrest or a police case unless you pay, which real authorities do not do by message.",
        r"\b(police|cyber (bureau|police|cell)|customs officer|tax office|inland revenue|income tax)\b[^.!?]{0,60}?\b(fine|arrest|case|complaint|warrant|penalty|illegal)\b",
        r"\b(fine|arrest|warrant|police case)\b[^.!?]{0,40}?\b(immediately|avoid|pay|today)\b",
        r"\b(jarimana|giraftar)\b",
        r"(गिरफ्तार|जरिवाना)|(प्रहरी|साइबर|कस्टम)[^।.!?]{0,50}(उजुरी|मुद्दा)",
    ),
    _r(
        "refund_bait", 0.30, "other",
        "It offers a refund or tax refund, then asks for your card or bank details.",
        r"\b(tax refund|eligible for (a |the )?refund|refund of rs|claim your refund)\b",
        r"\brefund (aauncha|aaucha|line)\b",
        r"(रिफन्ड)",
    ),
    _r(
        "new_number_claim", 0.30, "other",
        "It says it is a relative or friend on a new number, a common way to ask for emergency money.",
        r"\b(this is my new number|i (have )?(lost|changed) my (phone|number)|lost my phone|naya number)\b",
        r"\bplease don'?t call\b|\bdon'?t call\b",
    ),
    _r(
        "urgent_money", 0.40, "other",
        "It asks for money urgently and rushes you, a sign of an emergency scam.",
        r"\b(urgent(ly)?|emergency|immediately|asap)\b[^.!?]{0,40}\b(send|transfer|need)\b[^.!?]{0,30}\b(rs|money|esewa|khalti)\b",
        r"\bneed rs\s?[\d,]+ urgently\b",
        r"\b(accident bhayo|hospital ma cha)\b[^.!?]{0,60}\b(paisa|rs|pathaunuhos)\b",
    ),

    # ---- weaker signals that add up ----
    _r(
        "urgency", 0.15, None,
        "It rushes you with a deadline or a limited offer.",
        r"\b(within \d+ ?(hours?|hrs|minutes|mins)|today only|valid today|offer (valid|ends)|ends tonight|immediately|urgent(ly)?|"
        r"right away|asap|act now|limited (stock|seats?|time)|last chance|expires? (today|tonight))\b|\btonight\b",
        r"\b(turuntai|aa?ja nai|seat limited|limited cha)\b",
        r"(तुरुन्त|आजै|आज नै|आज राति|सीमित छ|अहिले नै)",
    ),
    _r(
        "personal_info_request", 0.35, None,
        "It asks for personal details such as your citizenship number, passport or bank details.",
        r"\b(send|share|provide|reply with|submit)\b[^.!?]{0,30}\b(citizenship|passport|full name|national id|nid|bank details|account number|card number|address)\b",
        r"\b(citizenship|passport|nagarikta|naagarikta|bank details|account number|khata number)\b[^.!?]{0,20}\b(pathaunuhos|halnuhos|dinuhos|bhannuhos)\b",
        r"(नागरिकता|राहदानी|पासपोर्ट|खाता नम्बर)[^।.!?]{0,20}(पठाउनुहोस्|दिनुहोस्|बताउनुहोस्)",
    ),
    _r(
        "vague_lure", 0.25, "other",
        "It is vague on purpose and tries to get you to reply or click so a scammer can start a conversation.",
        r"\b(may be eligible|you are eligible|special reward|exclusive offer|reply (yes|y)|interested to know more|to know more|click here|"
        r"check your account soon|unusual activity|found your number)\b",
        r"\bthap jankari ko lagi\b|\breply garnuhos\b",
        r"(थप जानकारीका लागि सम्पर्क|इच्छुक भए|अवसर छ)",
    ),
    _r(
        "contact_unknown_number", 0.20, None,
        "It asks you to call or message an unknown number or a chat account.",
        r"\b(call|contact|whatsapp|telegram)\b[^.!?]{0,40}98[x\d]{8}",
        r"\bcontact (us |our hr )?on (telegram|whatsapp)\b|\btelegram @\w+|\bwhatsapp (now|garnuhos)\b",
    ),
)

_COMPILED: dict[str, list[re.Pattern[str]]] = {
    rule.id: [re.compile(p, re.IGNORECASE) for p in rule.patterns] for rule in RULES
}

# Sentences that warn the reader. They are removed before matching so that
# "Never share your OTP" does not look like a request for an OTP.
_WARNING_RE = re.compile(
    r"\b(do not|don't|dont|never|should not|must not|won't|will never)\b[^.!?]{0,25}\b(share|give|tell|disclose|reveal|send|ask|asks|call|request|click)\b"
    r"|\bwe never\b|\bbeware\b|\bbe careful\b"
    r"|nagarnuhos|nabhannuhos|nadinuhos|napathaunuhos|nahalnuhos|nabataunuhos|sodhdaina|sodhdainan"
    r"|नभन्नुहोस्|नदिनुहोस्|नगर्नुहोस्|नपठाउनुहोस्|सोध्दैन|सोद्धैन|सावधान",
    re.IGNORECASE,
)
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?।॥])\s+")


@dataclass
class RuleHit:
    id: str
    weight: float
    scam_type: str | None
    reason: str


@dataclass
class RulesResult:
    score: float = 0.0
    scam_type: str | None = None
    hits: list[RuleHit] = field(default_factory=list)

    @property
    def reasons(self) -> list[str]:
        return [hit.reason for hit in self.hits]


# --- helpers -----------------------------------------------------------------


def prepare(text: str) -> str:
    """Make text ready for matching: money dots removed, warning sentences dropped."""
    text = re.sub(r"\brs\.\s*", "rs ", text)
    text = text.replace("रु.", "रु ")
    sentences = _SENTENCE_SPLIT_RE.split(text)
    kept = [s for s in sentences if not _WARNING_RE.search(s)]
    return " ".join(kept)


def analyze_rules(cleaned: Normalized) -> RulesResult:
    """Score one normalized message. Never raises."""
    text = prepare(cleaned.text_no_urls)
    hits: list[RuleHit] = []
    for rule in RULES:
        if any(pattern.search(text) for pattern in _COMPILED[rule.id]):
            hits.append(RuleHit(rule.id, rule.weight, rule.scam_type, rule.reason))

    if "zero_width_chars" in cleaned.obfuscation_flags:
        hits.append(RuleHit(
            "hidden_characters", 0.30, "other",
            "It hides invisible characters inside words, a trick to slip past spam filters.",
        ))

    keep = 1.0
    for hit in hits:
        keep *= 1.0 - hit.weight
    hits.sort(key=lambda hit: hit.weight, reverse=True)

    votes: dict[str, float] = {}
    for hit in hits:
        if hit.scam_type:
            votes[hit.scam_type] = votes.get(hit.scam_type, 0.0) + hit.weight
    # "other" is the weakest guess: only choose it if nothing more specific scored.
    specific = {k: v for k, v in votes.items() if k != "other"}
    pool = specific or votes
    scam_type = max(pool, key=pool.get) if pool else None

    return RulesResult(score=round(1.0 - keep, 3), scam_type=scam_type, hits=hits)
