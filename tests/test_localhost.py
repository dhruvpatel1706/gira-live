"""Checks against the local Ollama server. Skipped unless GIRA_LIVE_LOCALHOST_TESTS=1.

They send GET requests only (version and model list); no model is loaded and nothing is generated.
"""

from __future__ import annotations

import json
import re
import urllib.request

import pytest

from gira_live.llm import HttpTransport, RemoteModelError, check_model_name
from gira_live.runner import server_info

BASE = "http://127.0.0.1:11434"


def _tags() -> list[str]:
    with urllib.request.urlopen(BASE + "/api/tags", timeout=10) as r:  # noqa: S310 (local URL)
        return [m["name"] for m in json.loads(r.read().decode()).get("models", [])]


@pytest.mark.localhost
def test_server_reports_version_and_digests() -> None:
    names = _tags()
    local = [n for n in names if not n.endswith(":cloud")][:2]
    info = server_info(HttpTransport(BASE), local)
    assert "error" not in info
    assert isinstance(info["ollama_version"], str) and info["ollama_version"]
    for name in local:
        assert re.fullmatch(r"[0-9a-f]{64}", info["models"][name]["digest"])


@pytest.mark.localhost
def test_cloud_tags_listed_by_the_server_are_refused() -> None:
    for name in _tags():
        if name.endswith(":cloud"):
            with pytest.raises(RemoteModelError):
                check_model_name(name)

