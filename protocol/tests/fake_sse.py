"""A fake model server writes its completion as a stream: the provider always asks for one."""

from __future__ import annotations

import json
from typing import Any


def sse(completion: dict[str, Any]) -> bytes:
    choice = completion["choices"][0]
    delta = dict(choice["message"])
    if delta.get("tool_calls"):
        delta["tool_calls"] = [{"index": i, **call} for i, call in enumerate(delta["tool_calls"])]
    chunk = {**completion, "choices": [{"index": 0, "delta": delta, "finish_reason": choice["finish_reason"]}]}
    return f"data: {json.dumps(chunk)}\n\ndata: [DONE]\n\n".encode()
