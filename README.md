# Thagi Check

A scam detector for messages and links in **Nepali (Devanagari), Romanized Nepali and English**.
Paste a message, get a verdict, a risk score, the likely scam type and plain-language reasons.

> Status: work in progress. Built solo for **GenHacks 2026** (AI, Agentic Systems, Cybersecurity and Dev Tools track).
>
> Built so far: text normalizer (Devanagari, Romanized Nepali, English), link checker, rule engine v1, `/analyze` API, an accuracy script (`eval/run_eval.py`) and a labeled dataset (`data/messages.csv`, synthetic). The local AI judge (Ollama, Llama 3.1 8B) and score fusion are built, and so is the web page in English and Nepali.

## Planned approach
- Pattern rules for common Nepal scam types (fake jobs, prize/lottery, OTP phishing, parcel scams)
- Link checker for look-alike eSewa, Khalti, bank and Daraz domains
- Local LLM judge (Ollama) so private messages never leave the device
- Score fusion with an honest "no red flags found" result. The tool never says a message is "safe".

## The web page
- Paste box, three example messages, and a verdict card with the score, reasons, advice and any links found (shown as text, never clickable).
- **English and Nepali.** The button at the top right switches at once, without checking again. The AI judge's own notes stay in English.
- Everything, including the font, is served by the app, so the page loads nothing from other sites.

Page text is in `web/i18n.json`. Nepali for the reasons and advice is in `app/nepali.py`.

## How the score is made
The rules, the link checker and the AI judge each give a score from 0 to 1.
- The starting point is the higher of the rules score and the link score.
- The AI judge can only add to it, so a message cannot talk the model into a safer result.
- On its own the AI judge can reach **suspicious**, never **likely scam**. That needs the rules or links to see something too.

| Score | Verdict |
|---|---|
| 0.70 and up | likely scam |
| 0.40 to below 0.70 | suspicious |
| below 0.40 | no red flags found |

## Run it
You need Python 3.10 or newer. Run these from the project folder.

**First time (Windows, PowerShell)**
```
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
If PowerShell blocks the activate script, run `Set-ExecutionPolicy -Scope Process RemoteSigned` and try again.

**First time (Linux or macOS)**
```
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**Start the app** (activate `.venv` first in every new terminal)
```
python -m uvicorn app.main:app --reload
```
Open http://127.0.0.1:8000, paste a message and press **Check message** (or Ctrl+Enter). The API page is at http://127.0.0.1:8000/docs. Press Ctrl+C to stop.

**Tests and accuracy**
```
python -m pytest                  # run the tests
python eval/check_data.py         # check the dataset
python eval/run_eval.py --errors  # accuracy on the dev set, with every mistake listed
python eval/run_eval.py --model llama3.1:8b   # same, with the local AI judge
python eval/final_eval.py          # final test set run, once only
python eval/fusion_report.py      # fusion against "highest score wins", needs no model
```

## Local AI judge (optional but recommended)
The AI judge reads each message with a small language model that runs **on your own computer** through [Ollama](https://ollama.com). Messages are never sent to an outside AI service, and the code refuses any non-local Ollama address. Without Ollama the app still works with the rules and the link checker, and says so in the result.
```
ollama pull llama3.1:8b                       # about 4.9 GB
python eval/compare_models.py                 # compare models on the dev set
python eval/compare_models.py --data data/fresh_messages.csv   # on wording the rules were not fitted to
python -m uvicorn app.main:app --reload
```
Settings: `THAGI_LLM` (`auto` or `off`), `THAGI_LLM_MODEL`, `OLLAMA_HOST`, `THAGI_LLM_TIMEOUT`. Check `/status` to see whether the judge is ready.

## Model choice
Gemma 3 4B, Qwen3 8B and Llama 3.1 8B were compared on the development data. Llama 3.1 8B raised the fewest false alarms, so it is the default. To try another, set `THAGI_LLM_MODEL`.

**Built with Llama.** Llama 3.1 is licensed under the Llama 3.1 Community License, Copyright © Meta Platforms, Inc. All Rights Reserved.

## Tools and AI disclosure
See [TOOLS.md](TOOLS.md).

## License
MIT