import json
import re
from pathlib import Path
from typing import get_args

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.schemas import ScamType, Verdict
from app.urlcheck import WEIGHTS

WEB = Path(__file__).resolve().parent.parent / "web"
STRINGS = json.loads((WEB / "i18n.json").read_text(encoding="utf-8"))
client = TestClient(app)


@pytest.mark.parametrize("path", [
    "/", "/static/style.css", "/static/app.js", "/static/i18n.json",
    "/static/fonts/mukta-devanagari-400-normal.woff2", "/static/favicon.svg",
])
def test_page_files_are_served(path):
    assert client.get(path).status_code == 200


def test_both_languages_have_the_same_texts():
    assert set(STRINGS["en"]) == set(STRINGS["ne"])
    assert all(STRINGS[lang][key].strip() for lang in STRINGS for key in STRINGS[lang])


def test_every_value_the_api_can_send_has_a_label():
    needed = {f"verdict_{v}" for v in get_args(Verdict)}
    needed |= {f"type_{t}" for t in get_args(ScamType) if t != "none"}
    needed |= {f"flag_{f}" for f in WEIGHTS}
    assert not needed - set(STRINGS["en"])


def test_every_text_used_by_the_page_exists():
    html = (WEB / "index.html").read_text(encoding="utf-8")
    used = set(re.findall(r'data-i18n(?:-placeholder)?="([a-z_]+)"', html))
    assert used and not used - set(STRINGS["en"])


def test_the_page_loads_nothing_from_other_sites():
    for name in ("index.html", "style.css", "app.js"):
        text = (WEB / name).read_text(encoding="utf-8")
        assert not re.search(r"""(src=|href=|url\(|fetch\()\s*["']?https?://""", text), name


def test_the_page_never_builds_html_from_text():
    script = (WEB / "app.js").read_text(encoding="utf-8")
    assert "innerHTML" not in script and "insertAdjacentHTML" not in script
