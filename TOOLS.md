# Tools used

Updated as the project grows. Every library, model and AI tool goes here.

| Tool | What I used it for |
|---|---|
| Claude (Anthropic) | Planning and the project guide. Claude drafted most of the code, tests and documentation: the normalizer, pattern rules, link checker, local AI judge, score fusion, web page, evaluation scripts, the Nepali and English text, the README and its diagram, and bug fixes. Claude also drafted every example message in `data/`, which is synthetic and based on public scam descriptions; no real private messages are used. I directed the work, ran it on my computer, compared the models and ran the final test. I review and understand all code and data I submit. |
| Git and GitHub | Version control and hosting |
| VS Code | Editor |
| Python 3 | Language for the backend. Uses the standard library for text handling, link parsing, calls to Ollama and the evaluation scripts |
| FastAPI | Web API (`/analyze`, `/health`) |
| Uvicorn | Server that runs the FastAPI app |
| Pydantic | Request and response validation (installed with FastAPI) |
| pytest | Automated tests |
| HTTPX | Test client for the API tests |
| Ollama | Runs the language model locally so private messages never leave the computer |
| Llama 3.1 8B (`llama3.1:8b`), Built with Llama | The local AI judge. Chosen because it raised the fewest false alarms |
| Gemma 3 4B (`gemma3:4b`), Qwen3 8B (`qwen3:8b`) | Compared with Llama 3.1 8B and not used in the app |
| Mukta font (Ek Type), SIL Open Font License 1.1, from the `@fontsource/mukta` package | Nepali and English text on the web page. License in `web/fonts/OFL.txt` |
| Clipchamp text to speech (Microsoft) | The AI voice that narrates the demo video. The narration script was drafted with Claude and the voice is generated |
| YouTube | Hosts the demo video |
