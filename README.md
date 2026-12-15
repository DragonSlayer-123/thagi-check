# Thagi Check

A scam checker for messages and links in **Nepali (Devanagari), Romanized Nepali and English**.
Paste a message and get a verdict, a risk score, the likely scam type, the reasons and what to do next.
It runs on your own computer, and messages are not saved or sent to an outside AI service.

Built solo for **GenHacks 2026** (AI, Agentic Systems, Cybersecurity and Dev Tools track).

![A scam message checked in English](docs/screenshots/1-likely-scam-english.png)
![The same kind of message checked in Nepali](docs/screenshots/3-likely-scam-nepali.png)

## Why
Scam messages in Nepal often arrive as fake prizes, job offers, parcel fees, or requests for an OTP, PIN or password, and they are written in Nepali, in Nepali with English letters, or in English. Thagi Check is for the moment before you reply, click or pay.

## What it does
- **Three checks on every message:** 28 pattern rules, 14 link checks and a local AI model.
- **Three verdicts:** likely scam, suspicious, or no red flags found. It never says a message is "safe".
- **Explains itself:** plain reasons, advice, and each link shown as text so it cannot be clicked.
- **English and Nepali** page, switched without checking again.
- **Still works without the AI model**, using the rules and link checks, and says the result is partial.

## How it works
```mermaid
flowchart TD
    A[Pasted message] --> B[Normalize text and find links]
    B --> C[Pattern rules]
    B --> D[Link checker]
    B --> E[Local AI model in Ollama]
    C --> F[Score fusion]
    D --> F
    E --> F
    F --> G[Verdict, score, reasons and advice]
```

| Part | File | Job |
|---|---|---|
| Normalizer | `app/normalize.py` | Cleans the text, finds links, guesses the language |
| Rules | `app/rules.py` | Looks for known scam patterns |
| Link checker | `app/urlcheck.py` | Reads each link's address for look-alike brands and other tricks. It never opens the link |
| AI judge | `app/llm.py` | Asks Llama 3.1 8B through Ollama, on this computer only |
| Fusion | `app/scoring.py` | Combines the three scores |
| Web page and API | `app/main.py`, `web/` | FastAPI serving plain HTML, CSS and JavaScript |

### How the score is made
The rules, the link checker and the AI judge each give a score from 0 to 1.
- The starting point is the higher of the rules score and the link score.
- The AI judge can only add to it, so a message cannot talk the model into a safer result.
- On its own the AI judge can reach **suspicious**, never **likely scam**. That needs the rules or links to see something too.

| Score | Verdict |
|---|---|
| 0.70 and up | likely scam |
| 0.40 to below 0.70 | suspicious |
| below 0.40 | no red flags found |

## Results
All messages used here are synthetic, drafted with an AI tool. None is a real private message. "Flagged" means suspicious or likely scam.

**Development set, 170 messages.** The rules were improved by looking at these, so the numbers are optimistic.

| | Rules and links only | With the AI model |
|---|---|---|
| Scam or suspicious messages flagged | 95 of 97 | 95 of 97 |
| Legitimate messages flagged | 0 of 73 | 3 of 73 |
| Legitimate messages called likely scam | 0 of 73 | 0 of 73 |

**Fresh wording, 40 messages.** The rules were not fitted to these. They were looked at while the score fusion was designed, so they are not fully unseen.

| | Rules and links only | With the AI model |
|---|---|---|
| Scams flagged | 14 of 24 | 24 of 24 |
| Legitimate messages flagged | 1 of 16 | 3 of 16 |
| Legitimate messages called likely scam | 0 of 16 | 1 of 16 |

The rules do well on wording they know and miss a lot of new wording. The AI model catches what they miss, at the cost of some false alarms.

### Choosing the model
| Model | Legitimate flagged, development | Legitimate flagged, fresh wording |
|---|---|---|
| **Llama 3.1 8B** | 3 of 73 | 3 of 16 |
| Gemma 3 4B | 7 of 73 | 7 of 16 |
| Qwen3 8B | 11 of 73 | 7 of 16 |

All three flagged every scam in the fresh set. Llama 3.1 8B raised the fewest false alarms, so it is the default. To try another, set `THAGI_LLM_MODEL`.

## Final test results
38 messages (22 scam, 14 legitimate, 2 suspicious) were held back and run once, with Llama 3.1 8B, on commit `3d40b5d`. The full numbers are in [final_test.json](eval/results/final_test.json).

| | Rules and links only | Whole app |
|---|---|---|
| Scams flagged | 22 of 22 | 22 of 22 |
| Scams called likely scam | 20 of 22 | 22 of 22 |
| Legitimate messages flagged | 0 of 14 | 1 of 14 |
| Legitimate messages called likely scam | 0 of 14 | 0 of 14 |
| Messages labelled suspicious that were flagged | 1 of 2 | 2 of 2 |
| Precision | 100% | 96% |
| Recall | 96% | 100% |
| F1 | 98% | 98% |

**These scores flatter the app.** The test messages were written in the same batches as many of the development messages, so their wording is alike. For wording the rules have not met, the fresh set above is the better guide: rules and links alone flagged 14 of 24 scams, and the whole app flagged all 24 with 3 false alarms in 16 genuine messages. All of it is synthetic, drafted by Claude, the AI tool that also helped write the rules.

Bug fixes made after this run (link detection, official site addresses, repeated reasons and error handling) leave the rules-and-links result of every message in `data/` unchanged.

## Limitations
- **The test data is synthetic and small.** Expect worse results on real messages.
- **False alarms happen**, especially on genuine delivery and office messages.
- **A scammer can slip past the rules.** A sentence containing a warning such as "do not share" is ignored by them, so a request hidden in the same sentence is missed.
- **The AI model reads only the first 2,000 characters.** The rules and link checks read the whole message.
- **Vague messages can pass.** A message that only asks you to reply, with no request for money or details, may show no red flags.
- **The AI model's reasons can be wrong**, and they are in English even on the Nepali page.
- **The Nepali text was drafted with an AI tool** and may sound unnatural in places.
- **Links are not opened.** A scam page on an ordinary-looking address can pass the link check.
- **The brand list is short**, so look-alikes of other companies can be missed.
- **Text only.** Screenshots and voice messages are not read.
- **It needs a computer that can run the model** (about a 4.9 GB download). How fast it answers depends on the hardware.

## Run it
You need Python 3.10 or newer. Get the code, then run everything from the project folder.
```
git clone https://github.com/DragonSlayer-123/thagi-check.git
cd thagi-check
```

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

**Get the AI model** (optional but recommended): install [Ollama](https://ollama.com), then
```
ollama pull llama3.1:8b
```

**Start the app** (activate `.venv` first in every new terminal)
```
python -m uvicorn app.main:app --reload
```
Open http://127.0.0.1:8000, paste a message and press **Check message** (or Ctrl+Enter). The API page is at http://127.0.0.1:8000/docs. Press Ctrl+C to stop.

Settings: `THAGI_LLM` (`auto` or `off`), `THAGI_LLM_MODEL`, `OLLAMA_HOST`, `THAGI_LLM_TIMEOUT`. The code refuses an Ollama address that is not on this computer unless you set `THAGI_ALLOW_REMOTE_LLM=1`. Check `/status` to see whether the judge is ready.

**Tests and accuracy**
```
python -m pytest                  # run the tests
python eval/check_data.py         # check the dataset
python eval/run_eval.py --errors  # rules and links on the development set, with every mistake
python eval/run_eval.py --model llama3.1:8b   # same, with the AI judge
python eval/compare_models.py     # compare models
python eval/fusion_report.py      # fusion against "highest score wins", needs no model
python eval/final_eval.py         # final test set run, once only
```

## Tools and AI disclosure
See [TOOLS.md](TOOLS.md).

**Built with Llama.** Llama 3.1 is licensed under the Llama 3.1 Community License, Copyright © Meta Platforms, Inc. All Rights Reserved.

## License
MIT
