# Thagi Check

A scam detector for messages and links in **Nepali (Devanagari), Romanized Nepali and English**.
Paste a message, get a verdict, a risk score, the likely scam type and plain-language reasons.

> Status: work in progress. Built solo for **GenHacks 2026** (AI, Agentic Systems, Cybersecurity and Dev Tools track). Started December 2026.
>
> Built so far: text normalizer (Devanagari, Romanized Nepali, English), link checker, rule engine v1, `/analyze` API, an accuracy script (`eval/run_eval.py`) and a labeled dataset (`data/messages.csv`, synthetic). The local AI judge (Ollama) is built; choosing the best model and proper score fusion are next.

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
python eval/run_eval.py --errors  # accuracy on the dev set, with every mistake listed
python eval/run_eval.py --model gemma3:4b   # same, with the local AI judge
```

## Local AI judge (optional but recommended)
The AI judge reads each message with a small language model that runs **on your own computer** through [Ollama](https://ollama.com). Messages are never sent to an outside AI service, and the code refuses any non-local Ollama address. Without Ollama the app still works with the rules and the link checker, and says so in the result.
```
ollama pull gemma3:4b                         # about 3.3 GB
python eval/compare_models.py                 # compare models on the dev set, pick the best
set THAGI_LLM_MODEL=gemma3:4b                 # Windows (use `export` on Linux/macOS)
uvicorn app.main:app --reload
```
Settings: `THAGI_LLM` (`auto` or `off`), `THAGI_LLM_MODEL`, `OLLAMA_HOST`, `THAGI_LLM_TIMEOUT`. Check `/status` to see whether the judge is ready.

## Tools and AI disclosure
See [TOOLS.md](TOOLS.md).

## License
MIT