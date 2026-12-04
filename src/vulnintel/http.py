"""Shared HTTP session with retries and polite rate limiting."""

from __future__ import annotations

import os
import time

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

USER_AGENT = "vulnintel/0.1"


def session() -> requests.Session:
    s = requests.Session()
    retry = Retry(
        total=5,
        connect=2,
        backoff_factor=2,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=("GET",),
        respect_retry_after_header=True,
    )
    s.mount("https://", HTTPAdapter(max_retries=retry))
    s.headers["User-Agent"] = USER_AGENT
    return s


class RateLimiter:
    """Sleep so that consecutive calls are at least `interval` seconds apart."""

    def __init__(self, interval: float):
        self.interval = interval
        self._last = 0.0

    def wait(self) -> None:
        delta = time.monotonic() - self._last
        if delta < self.interval:
            time.sleep(self.interval - delta)
        self._last = time.monotonic()


def env(name: str) -> str | None:
    value = os.environ.get(name, "").strip()
    return value or None
