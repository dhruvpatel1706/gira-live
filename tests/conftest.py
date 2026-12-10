"""Every test runs with the network blocked.

Socket connections raise unless the test is marked `localhost` AND the environment variable
GIRA_LIVE_LOCALHOST_TESTS=1 is set, and even then only to 127.0.0.1/localhost. So no test run can call
a model or anything else by accident.
"""

from __future__ import annotations

import os
import socket
from typing import Any

import pytest
from hypothesis import settings

# Property tests run with a fixed seed by default, so every machine and CI see the same examples.
# HYPOTHESIS_PROFILE=explore searches with a random seed (and keeps found examples in .hypothesis/).
settings.register_profile("repro", derandomize=True, database=None, deadline=None, print_blob=True)
settings.register_profile("explore", derandomize=False, deadline=None, print_blob=True)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "repro"))

_real_connect = socket.socket.connect
_real_connect_ex = socket.socket.connect_ex
_real_create_connection = socket.create_connection
_LOCAL = {"127.0.0.1", "localhost", "::1"}


class NetworkBlockedError(RuntimeError):
    pass


def _host(address: Any) -> str:
    return str(address[0]) if isinstance(address, tuple) else str(address)


def localhost_tests_enabled() -> bool:
    return os.environ.get("GIRA_LIVE_LOCALHOST_TESTS") == "1"


@pytest.fixture(autouse=True)
def _block_network(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    allow_local = request.node.get_closest_marker("localhost") is not None and localhost_tests_enabled()

    def guarded_connect(self: socket.socket, address: Any) -> Any:
        if allow_local and _host(address) in _LOCAL:
            return _real_connect(self, address)
        raise NetworkBlockedError(f"network access blocked in tests: {address!r}")

    def guarded_connect_ex(self: socket.socket, address: Any) -> Any:
        if allow_local and _host(address) in _LOCAL:
            return _real_connect_ex(self, address)
        raise NetworkBlockedError(f"network access blocked in tests: {address!r}")

    def guarded_create_connection(address: Any, *args: Any, **kwargs: Any) -> Any:
        if allow_local and _host(address) in _LOCAL:
            return _real_create_connection(address, *args, **kwargs)
        raise NetworkBlockedError(f"network access blocked in tests: {address!r}")

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
    monkeypatch.setattr(socket, "create_connection", guarded_create_connection)


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if localhost_tests_enabled():
        return
    skip = pytest.mark.skip(reason="talks to a local model server; set GIRA_LIVE_LOCALHOST_TESTS=1 to run")
    for item in items:
        if "localhost" in item.keywords:
            item.add_marker(skip)
