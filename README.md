# Thagi Check

A scam detector for messages and links in **Nepali (Devanagari), Romanized Nepali and English**.
Paste a message, get a verdict, a risk score, the likely scam type and plain-language reasons.

> Status: work in progress. Built solo for **GenHacks 2026** (AI, Agentic Systems, Cybersecurity and Dev Tools track). Started December 2026.
>
> Built so far: text normalizer (Devanagari, Romanized Nepali, English), link checker, `/analyze` API, and a labeled test dataset (`data/messages.csv`, synthetic). The rule engine and the local LLM judge are next, so message text is not analysed yet.

## Planned approach
- Pattern rules for common Nepal scam types (fake jobs, prize/lottery, OTP phishing, parcel scams)
- Link checker for look-alike eSewa, Khalti, bank and Daraz domains
- Local LLM judge (Ollama) so private messages never leave the device
- Score fusion with an honest "no red flags found" result. The tool never says a message is "safe".

## Run it
```
pip install -r requirements.txt
uvicorn app.main:app --reload     # then open http://127.0.0.1:8000
pytest                            # run the tests
python eval/check_data.py         # check the dataset
```

## Tools and AI disclosure
See [TOOLS.md](TOOLS.md).

## License
MIT