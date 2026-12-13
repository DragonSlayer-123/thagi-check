"""Nepali versions of the reasons and advice the app shows.

Every sentence written by the rules, the link checker and the advice lists has a
translation here. tests/test_nepali.py fails if one is missing, so adding a rule
means adding its Nepali line too. The AI judge writes its own English sentences,
which are shown as they are.
"""
from __future__ import annotations

import re

_EXACT: dict[str, str] = {
    # ---- rules ----
    "It asks you to send or enter an OTP, PIN, password or card details. Real banks and wallets never ask for these.":
        "यसले OTP, PIN, पासवर्ड वा कार्डको विवरण पठाउन वा हाल्न भन्छ। साँचो बैंक र वालेटले यस्तो कहिल्यै माग्दैनन्।",
    "It threatens that your account, wallet or SIM will be blocked, a pressure tactic used to make you act without thinking.":
        "यसले तपाईंको खाता, वालेट वा सिम बन्द हुने धम्की दिन्छ। नसोची काम गराउन यस्तो दबाब दिइन्छ।",
    "It pushes you to update or verify your KYC, a favourite excuse in wallet and bank phishing.":
        "यसले KYC अपडेट वा प्रमाणित गर्न दबाब दिन्छ। वालेट र बैंक ठगीमा यो बहाना धेरै प्रयोग हुन्छ।",
    "The sender claims to be bank or customer-care staff and asks you to act.":
        "पठाउनेले आफूलाई बैंक वा ग्राहक सेवाको कर्मचारी बताएर केही गर्न भन्छ।",
    "It asks you to pay a fee, tax, deposit or charge first before you receive a prize, job, loan or parcel.":
        "पुरस्कार, जागिर, ऋण वा पार्सल पाउनुअघि नै शुल्क, कर वा धरौटी तिर्न भन्छ।",
    "It mentions a registration, processing, customs or delivery fee, which scammers use to collect money first.":
        "यसमा दर्ता, प्रक्रिया, भन्सार वा डेलिभरी शुल्कको कुरा छ। ठगहरूले पहिले पैसा असुल्न यस्तो शुल्क देखाउँछन्।",
    "It tells you to send a set amount of money straight away.":
        "यसले तोकिएको रकम तुरुन्तै पठाउन भन्छ।",
    "It wants full or half payment in advance, with no cash on delivery or returns, which is how fake online shops work.":
        "सामान पाउँदा पैसा तिर्ने वा फिर्ता गर्ने सुविधा नदिई पूरा वा आधा रकम अग्रिम माग्छ। नक्कली अनलाइन पसलहरू यसरी नै चल्छन्।",
    "The price or discount looks too good to be true.":
        "मूल्य वा छुट पत्याउन गाह्रो हुने गरी धेरै सस्तो देखिन्छ।",
    "It says you won a prize or lottery you never entered, a classic scam.":
        "तपाईंले भाग नै नलिएको पुरस्कार वा चिट्ठा परेको भन्छ। यो पुरानो ठगी तरिका हो।",
    "It offers an easy or overseas job with big pay, often used to collect fees from job seekers.":
        "धेरै तलबको सजिलो वा वैदेशिक जागिर देखाउँछ। जागिर खोज्नेबाट शुल्क असुल्न यस्तो प्रयोग गरिन्छ।",
    "It promises guaranteed profit or doubled money, which no honest investment can promise.":
        "पक्का नाफा वा दोब्बर पैसाको वाचा गर्छ। इमानदार लगानीले यस्तो वाचा गर्न सक्दैन।",
    "It offers a loan with no documents or an instant approval, then asks for a fee.":
        "कागजात बिना वा तुरुन्तै ऋण दिने भन्छ, अनि शुल्क माग्छ।",
    "It says a parcel is stuck, held at customs or could not be delivered, a common pretext to collect a fee or your details.":
        "पार्सल अड्किएको, भन्सारमा रोकिएको वा पुर्‍याउन नसकिएको भन्छ। शुल्क वा विवरण लिन यो बहाना धेरै प्रयोग हुन्छ।",
    "It threatens fines, arrest or a police case unless you pay, which real authorities do not do by message.":
        "पैसा नतिरे जरिवाना, पक्राउ वा मुद्दाको धम्की दिन्छ। साँचो निकायले सन्देशबाट यसो गर्दैनन्।",
    "It offers a refund or tax refund, then asks for your card or bank details.":
        "पैसा वा कर फिर्ता दिने भन्छ, अनि कार्ड वा बैंक विवरण माग्छ।",
    "It says it is a relative or friend on a new number, a common way to ask for emergency money.":
        "नयाँ नम्बरबाट आफन्त वा साथी हुँ भन्छ। आपत् परेको भन्दै पैसा माग्न यस्तो गरिन्छ।",
    "It asks for money urgently and rushes you, a sign of an emergency scam.":
        "हतार लगाउँदै तुरुन्तै पैसा माग्छ। यो आपत्‌कालीन ठगीको संकेत हो।",
    "It says money was sent to you by mistake and asks you to send it back, a common trick that can pull you into a fraud.":
        "गल्तीले पैसा पठाएँ, फिर्ता पठाइदिनुस् भन्छ। यसले तपाईंलाई ठगीमा फसाउन सक्छ।",
    "The seller cannot meet and wants payment before anything is delivered, a pattern in online selling scams.":
        "बेच्ने मान्छे भेट्न नसक्ने भन्छ र सामान दिनुअघि नै पैसा माग्छ। अनलाइन बिक्री ठगीमा यस्तो हुन्छ।",
    "It threatens to cut your electricity, line or service over an unpaid bill and tells you to call or pay at once.":
        "बिल नतिरेको भन्दै बिजुली, लाइन वा सेवा काट्ने धम्की दिन्छ र तुरुन्तै फोन गर्न वा तिर्न भन्छ।",
    "It talks about a large sum of money and a 'trusted partner' to move it, the classic advance-fee story.":
        "ठूलो रकम र त्यसलाई सार्न 'विश्वासिलो साझेदार' चाहिएको कुरा गर्छ। यो अग्रिम शुल्क ठगीको पुरानो कथा हो।",
    "It rushes you with a deadline or a limited offer.":
        "म्याद वा सीमित अफर देखाएर हतार लगाउँछ।",
    "It asks for personal details such as your citizenship number, passport or bank details.":
        "नागरिकता नम्बर, राहदानी वा बैंक विवरण जस्ता व्यक्तिगत जानकारी माग्छ।",
    "It is vague on purpose and tries to get you to reply or click so a scammer can start a conversation.":
        "जानीजानी अस्पष्ट लेखिएको छ, ताकि तपाईंले जवाफ दिनुहोस् वा क्लिक गर्नुहोस् र ठगले कुरा सुरु गर्न सकोस्।",
    "It warns of unusual or suspicious activity without giving any detail, a common opener for account scams.":
        "कुनै विवरण नदिई असामान्य वा शंकास्पद गतिविधि भएको चेतावनी दिन्छ। खाता ठगी प्रायः यसरी सुरु हुन्छ।",
    "It asks you to call or message an unknown number or a chat account.":
        "अपरिचित नम्बर वा च्याट खातामा फोन वा सन्देश गर्न भन्छ।",
    "It hides invisible characters inside words, a trick to slip past spam filters.":
        "शब्दभित्र नदेखिने अक्षर लुकाइएको छ। स्प्याम फिल्टर छल्न यस्तो गरिन्छ।",
    # ---- link checker (fixed sentences) ----
    "The link uses a number address instead of a normal website name.":
        "लिङ्कमा वेबसाइटको नामको सट्टा अंकको ठेगाना छ।",
    "The link name uses disguised look-alike characters.":
        "लिङ्कको नाममा उस्तै देखिने नक्कली अक्षरहरू छन्।",
    "It is a shortened link, so you cannot see where it really leads.":
        "यो छोट्याइएको लिङ्क हो, त्यसैले यो वास्तवमा कहाँ जान्छ देखिँदैन।",
    "The page sits on a free hosting service that scam pages often use.":
        "यो पेज निःशुल्क होस्टिङमा छ, जुन ठगी पेजहरूले धेरै प्रयोग गर्छन्।",
    "The link name is stuffed with hyphens, a common look-alike pattern.":
        "लिङ्कको नाममा धेरै ड्यास (-) छन्। नक्कली ठेगानामा यस्तो धेरै देखिन्छ।",
    "The link downloads an app file (.apk) outside the official app store.":
        "लिङ्कले आधिकारिक एप स्टोर बाहिरबाट एप फाइल (.apk) डाउनलोड गराउँछ।",
    "The link name contains words scammers like, such as verify, claim or login.":
        "लिङ्कको नाममा verify, claim वा login जस्ता ठगहरूले रुचाउने शब्द छन्।",
    "The link path asks you to log in, verify or claim something.":
        "लिङ्कले लग इन गर्न, प्रमाणित गर्न वा केही दाबी गर्न भन्छ।",
    "The link does not use a secure (https) connection.":
        "लिङ्कले सुरक्षित (https) जडान प्रयोग गर्दैन।",
    # ---- advice ----
    "Never share an OTP, PIN or password with anyone, even someone who says they are from your bank or wallet.":
        "OTP, PIN वा पासवर्ड कसैलाई नदिनुहोस्, बैंक वा वालेटबाट हुँ भन्नेलाई पनि।",
    "Do not click links in unexpected messages. Open the official app or website yourself.":
        "अचानक आएको सन्देशका लिङ्क नथिच्नुहोस्। आधिकारिक एप वा वेबसाइट आफैँ खोल्नुहोस्।",
    "Do not reply, click any link or send money.":
        "जवाफ नदिनुहोस्, कुनै लिङ्क नथिच्नुहोस् र पैसा नपठाउनुहोस्।",
    "If you already shared an OTP or PIN, contact your bank or wallet provider right away.":
        "OTP वा PIN दिइसक्नुभएको छ भने तुरुन्तै आफ्नो बैंक वा वालेटलाई खबर गर्नुहोस्।",
    "You can report it to the Nepal Police Cyber Bureau.":
        "तपाईं नेपाल प्रहरीको साइबर ब्युरोमा उजुरी दिन सक्नुहुन्छ।",
    "Verify with the sender through an official number or app before you do anything.":
        "केही गर्नुअघि आधिकारिक नम्बर वा एपबाट पठाउनेको पुष्टि गर्नुहोस्।",
    "Do not pay any fee to receive a prize, job, loan or parcel.":
        "पुरस्कार, जागिर, ऋण वा पार्सल पाउन कुनै शुल्क नतिर्नुहोस्।",
    "No red flags were found, but this does not prove the message is safe.":
        "खतराको संकेत भेटिएन, तर यसले सन्देश सुरक्षित छ भन्ने प्रमाणित गर्दैन।",
    # ---- pipeline ----
    "The pattern rules and link checker found nothing, so this rests on the AI model alone. Its reasons can be wrong.":
        "नियम र लिङ्क जाँचले केही भेटेनन्, त्यसैले यो नतिजा AI मोडेलको मात्र आधारमा हो। यसका कारणहरू गलत हुन सक्छन्।",
}

# Link checker sentences that contain a name or an address.
_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern), template)
    for pattern, template in (
        (r"The link has an '@' in it, a trick that makes it look like one site while it really opens (.+)\.",
         "लिङ्कमा '@' छ। यसले एउटा साइट जस्तो देखाएर वास्तवमा {0} खोल्छ।"),
        (r"The link name mentions (.+), but (.+) is not an official (.+) address\.",
         "लिङ्कको नाममा {0} छ, तर {1} {2} को आधिकारिक ठेगाना होइन।"),
        (r"The link name looks like a misspelling of (.+), but (.+) is not an official address\.",
         "लिङ्कको नाम {0} को गलत हिज्जे जस्तो देखिन्छ। {1} आधिकारिक ठेगाना होइन।"),
        (r"The link mentions (.+) in its path, but it is hosted on (.+), not on (.+)'s own site\.",
         "लिङ्कमा {0} लेखिएको छ, तर यो {1} मा छ, {2} को आफ्नै साइटमा होइन।"),
        (r"The ending '\.(.+)' is common on throwaway scam sites\.",
         "'.{0}' मा टुंगिने ठेगाना अस्थायी ठगी साइटहरूमा धेरै देखिन्छ।"),
    )
)

_AI_PREFIX = "AI note: "


def to_nepali(sentence: str) -> str:
    """The Nepali version of one sentence, or the sentence itself if there is none."""
    if sentence.startswith(_AI_PREFIX):
        return "AI को टिप्पणी: " + sentence[len(_AI_PREFIX):]
    if sentence in _EXACT:
        return _EXACT[sentence]
    for pattern, template in _PATTERNS:
        match = pattern.fullmatch(sentence)
        if match:
            return template.format(*match.groups())
    return sentence
