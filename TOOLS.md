# Tools used

Updated as the project grows. Every library, model and AI tool goes here.

| Tool | What I used it for |
|---|---|
| Claude (Anthropic) | Project planning, the project guide, advice and code help (including the first draft of `app/urlcheck.py` and its tests). Claude also drafted the synthetic example messages in `data/messages.csv` from public scam descriptions; no real private messages are used. Claude also drafted the synthetic messages in `data/fresh_messages.csv` (used to compare models) and the code that lets `eval/compare_models.py` read it. I review and understand all code and data I submit. |
| Git and GitHub | Version control and hosting |
| VS Code | Editor |
| Python 3 | Language for the backend. Standard-library modules used so far: `re`, `unicodedata`, `csv`, `ipaddress`, `urllib.parse`, `dataclasses` |
| FastAPI | Web API (`/analyze`, `/health`) |
| Uvicorn | Server that runs the FastAPI app |
| Pydantic | Request and response validation (installed with FastAPI) |
| pytest | Automated tests |
| HTTPX | Test client for the API tests |
| Ollama | Runs the language model locally so private messages never leave the computer |
| Candidate models compared on the dev set | Gemma 3 4B (`gemma3:4b`), Qwen3 8B (`qwen3:8b`), Llama 3.1 8B (`llama3.1:8b`). The model I keep goes here once the comparison is done. |
