import json
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

# Tests must give the same answer on every computer, whether or not Ollama is
# installed. Individual tests turn the AI judge back on with a fake server.
os.environ["THAGI_LLM"] = "off"

from app import llm  # noqa: E402


@pytest.fixture(autouse=True)
def _forget_ollama_down_state():
    llm.reset_availability_cache()
    yield
    llm.reset_availability_cache()


class FakeOllama:
    """A tiny stand-in for Ollama so the AI judge can be tested without a model."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, dict]] = []
        self.models = ["gemma3:4b", llm.DEFAULT_MODEL]
        self.reply = {"scam_probability": 0.9, "scam_type": "otp_phishing", "reasons": ["Asks for an OTP."]}
        self.raw_content: str | None = None    # send this text instead of the JSON reply
        self.chat_status = 200
        self.reject_think = False               # answer 400 if the request contains "think"
        self.delay = 0.0
        self.url = ""

    def chat_requests(self) -> list[dict]:
        return [body for path, body in self.requests if path == "/api/chat"]


@pytest.fixture
def fake_ollama():
    fake = FakeOllama()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep test output quiet
            pass

        def _send(self, status: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            fake.requests.append((self.path, {}))
            if self.path == "/api/tags":
                self._send(200, {"models": [{"name": name} for name in fake.models]})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or b"{}")
            fake.requests.append((self.path, body))
            if fake.delay:
                time.sleep(fake.delay)
            if fake.reject_think and "think" in body:
                self._send(400, {"error": "think not supported"})
                return
            if fake.chat_status != 200:
                self._send(fake.chat_status, {"error": "model not found"})
                return
            content = fake.raw_content if fake.raw_content is not None else json.dumps(fake.reply)
            self._send(200, {"model": body.get("model"), "message": {"role": "assistant", "content": content}, "done": True})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    fake.url = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield fake
    server.shutdown()
    server.server_close()


@pytest.fixture
def closed_port_url() -> str:
    """A local address where nothing is listening, like Ollama not running."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    return f"http://127.0.0.1:{port}"
