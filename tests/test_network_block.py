from __future__ import annotations

import socket

import pytest

from gira_live.llm import HttpTransport, TransportError


def test_external_socket_is_blocked() -> None:
    with pytest.raises(RuntimeError, match="network access blocked"):
        socket.create_connection(("93.184.216.34", 80), timeout=1)


def test_local_model_server_is_blocked_without_marker() -> None:
    transport = HttpTransport("http://127.0.0.1:11434")
    with pytest.raises((TransportError, RuntimeError)):
        transport.post_json("/v1/chat/completions", {"model": "qwen2.5:3b", "messages": []}, timeout_s=2)


def test_raw_socket_connect_is_blocked() -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(RuntimeError, match="network access blocked"):
            s.connect(("127.0.0.1", 11434))
    finally:
        s.close()
