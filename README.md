# Thagi Check

A scam detector for messages and links in **Nepali (Devanagari), Romanized Nepali and English**.
Paste a message, get a verdict, a risk score, the likely scam type and plain-language reasons.

> Status: work in progress. Built solo for **GenHacks 2026** (AI, Agentic Systems, Cybersecurity and Dev Tools track). Started December 2026.

## Planned approach
- Pattern rules for common Nepal scam types (fake jobs, prize/lottery, OTP phishing, parcel scams)
- Link checker for look-alike eSewa, Khalti, bank and Daraz domains
- Local LLM judge (Ollama) so private messages never leave the device
- Score fusion with an honest "no red flags found" result. The tool never says a message is "safe".

## Tools and AI disclosure
See [TOOLS.md](TOOLS.md).

## License
MIT