# Tools used

Updated as the project grows. Every library, model and AI tool goes here.

| Tool | What I used it for |
|---|---|
| Claude (Anthropic) | Project planning, the project guide, advice and code help (including the first draft of `app/urlcheck.py` and its tests). Claude drafted the web page in `web/`, its English and Nepali text, the Nepali reasons and advice in `app/nepali.py`, and their tests. Claude also drafted the final evaluation script `eval/final_eval.py` and its tests. Claude also drafted the README, including its diagram, and bug fixes for links, joiners and long messages with `tests/test_bugfixes.py`. Claude also drafted the synthetic example messages in `data/messages.csv` from public scam descriptions; no real private messages are used. Claude also drafted the synthetic messages in `data/fresh_messages.csv` (used to compare models) and the code that lets `eval/compare_models.py` read it. Claude also drafted the score fusion in `app/scoring.py`, `eval/fusion_report.py` and their tests. I review and understand all code and data I submit. |
| Git and GitHub | Version control and hosting |
| VS Code | Editor |
| Python 3 | Language for the backend. Standard-library modules used so far: `re`, `unicodedata`, `csv`, `ipaddress`, `urllib.parse`, `dataclasses` |
| FastAPI | Web API (`/analyze`, `/health`) |
| Uvicorn | Server that runs the FastAPI app |
| Pydantic | Request and response validation (installed with FastAPI) |
| pytest | Automated tests |
| HTTPX | Test client for the API tests |
| Ollama | Runs the language model locally so private messages never leave the computer |
| Llama 3.1 8B (`llama3.1:8b`), Built with Llama | The local AI judge. Chosen because it raised the fewest false alarms |
| Gemma 3 4B (`gemma3:4b`), Qwen3 8B (`qwen3:8b`) | Compared with Llama 3.1 8B and not used in the app |
| Mukta font (Ek Type), SIL Open Font License 1.1, from the `@fontsource/mukta` package | Nepali and English text on the web page. License in `web/fonts/OFL.txt` |
