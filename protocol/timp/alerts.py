"""Send short messages about problems to one webhook of the owner.

The caller reports the problems that exist now, as often as it likes. A thread of its own sends the messages, so a
webhook that is slow or down never delays the caller. The caller writes every text from fixed words, numbers and
addresses of providers. It never passes on an error message, because that can hold a secret or text of a stranger.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
import json
import logging
import math
import os
from pathlib import Path
import threading
import time
from urllib.parse import urlsplit

import requests

REPEAT_SECONDS = 3_600.0
# A problem that comes and goes is one problem, so wait this long before saying that it is over.
CLEAR_SECONDS = 300.0
RETRY_SECONDS = 60.0
MAX_RETRY_SECONDS = 300.0
POST_TIMEOUT_SECONDS = 20.0

logger = logging.getLogger(__name__)


def setting(name: str, default: float) -> float:
    """Read a threshold from the environment."""
    raw = os.environ.get(name, "").strip()
    try:
        value = float(raw) if raw else default
    except ValueError:
        value = math.nan
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be a number that is not negative")
    return value


class Alerts:
    """Tells one webhook about each problem at most once an hour, and when it is over."""

    def __init__(self, url: str, sender: str, state_path: Path) -> None:
        try:
            valid = urlsplit(url).scheme in ("http", "https") and bool(urlsplit(url).hostname)
        except ValueError:
            valid = False
        if not valid:
            raise ValueError("TIMP_ALERT_WEBHOOK_URL must be an http:// or https:// address")  # Its path is a secret.
        self._url = url
        self._sender = sender
        self._state_path = state_path
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._closing = False
        self._due: dict[str, str] = {}
        self._gone: dict[str, float] = {}  # When a problem that the owner knows of was first absent.
        self._kept: set[str] = set()  # Facts that the caller wants to know again after a restart.
        self._unsaved = False
        self._told: dict[str, tuple[str, float, bool]] = self._load()  # Text, time, and whether it still exists.
        self._retry_at, self._failures = 0.0, 0
        self._thread = threading.Thread(target=self._run, daemon=True, name="timp-alerts")
        self._thread.start()

    @classmethod
    def from_env(cls, sender: str, state_path: Path) -> Alerts | None:
        url = os.environ.get("TIMP_ALERT_WEBHOOK_URL", "").strip()
        return cls(url, sender, state_path) if url else None

    def open(self) -> list[str]:
        """Keys of the problems that the owner knows of and that are not over, also from before a restart."""
        with self._lock:
            return [key for key, (_text, _at, exists) in self._told.items() if exists]

    def kept(self) -> frozenset[str]:
        """What `keep` was given, also before a restart."""
        with self._lock:
            return frozenset(self._kept)

    def keep(self, fact: str) -> None:
        """Write down one fact next to the alerts. Returns at once."""
        with self._lock:
            if fact not in self._kept:
                self._kept.add(fact)
                self._unsaved = True
        self._wake.set()

    def update(self, problems: Mapping[str, str], unknown: Collection[str] = ()) -> None:
        """Report all problems that exist now, as {key: text}. Returns at once.

        `unknown` are keys that the caller cannot judge now. They are neither told nor called over.
        """
        with self._lock:
            now = time.time()
            for key, text in problems.items():
                self._gone.pop(key, None)
                told = self._told.get(key)
                if told is None or not 0 <= now - told[1] < REPEAT_SECONDS:
                    self._due[key] = text  # Stays until it is delivered, even if the problem ends before that.
            for key, (_text, _at, exists) in self._told.items():
                if key in unknown:
                    self._gone.pop(key, None)
                elif exists and key not in problems:
                    self._gone.setdefault(key, time.monotonic())
        self._wake.set()

    def close(self, wait: float = 5.0) -> None:
        """Try once more to deliver what is due, for at most `wait` seconds."""
        self._closing = True
        self._wake.set()
        self._thread.join(wait)

    def _run(self) -> None:
        closing = False
        while not closing:
            closing = self._closing
            self._wake.wait(0 if closing else RETRY_SECONDS)
            self._wake.clear()
            if self._unsaved:
                self._unsaved = False
                self._save()
            if time.monotonic() >= self._retry_at or self._closing:
                try:
                    self._deliver()
                except Exception as exc:
                    logger.error("Could not send alerts: %s", type(exc).__name__)

    def _deliver(self) -> None:
        with self._lock:
            messages = [(key, text, True) for key, text in self._due.items()]
            over = time.monotonic() - CLEAR_SECONDS
            messages += [
                (key, self._told[key][0], False)
                for key, since in self._gone.items()
                if since <= over and key not in self._due
            ]
        for key, text, exists in messages:
            if not self._post(f"{self._sender}: {'' if exists else 'Over: '}{text}"):
                self._failures += 1
                self._retry_at = time.monotonic() + min(MAX_RETRY_SECONDS, RETRY_SECONDS * 2 ** min(self._failures - 1, 10))
                return
            self._failures, self._retry_at = 0, 0.0
            with self._lock:
                if exists:
                    self._due.pop(key, None)
                    self._told[key] = (text, time.time(), True)
                else:
                    # The time of the alert stays, so that a problem that returns soon is not a new one.
                    self._told[key] = (text, self._told[key][1], False)
                    self._gone.pop(key, None)
            self._save()

    def _post(self, text: str) -> bool:
        try:
            # A redirect would turn the POST into a GET without the message.
            with requests.post(
                self._url, json={"text": text}, timeout=POST_TIMEOUT_SECONDS, allow_redirects=False, stream=True
            ) as answer:
                if 200 <= answer.status_code < 300:
                    return True
                problem = f"HTTP {answer.status_code}"
        except requests.ReadTimeout:
            return True  # It has the message. To send it again every minute would be worse than to lose it.
        except (requests.RequestException, ValueError) as exc:
            problem = type(exc).__name__  # Its text would show the address of the webhook.
        if not self._failures:
            logger.warning("The alert webhook does not take messages (%s). Trying again later.", problem)
        return False

    def _load(self) -> dict[str, tuple[str, float, bool]]:
        """Read what the owner was told before a restart."""
        try:
            data = json.loads(self._state_path.read_text("utf-8"))
            self._kept = {str(fact) for fact in data.pop("kept", [])}
            return {str(key): (str(text), float(at), bool(exists)) for key, (text, at, exists) in data.items()}
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            logger.warning("Starting without the list of earlier alerts: %s", type(exc).__name__)
            return {}

    def _save(self) -> None:
        with self._lock:
            now = time.time()
            self._told = {k: v for k, v in self._told.items() if v[2] or 0 <= now - v[1] < REPEAT_SECONDS}
            text = json.dumps({**self._told, "kept": sorted(self._kept)})
        try:
            temporary = self._state_path.with_name(self._state_path.name + ".new")
            temporary.write_text(text, "utf-8")
            temporary.replace(self._state_path)
        except OSError as exc:
            logger.warning("Could not save the list of alerts: %s", type(exc).__name__)
