"""flightrec_capture — zero-dependency event emitter for the Agent Flight Recorder.

Your agent emits semantic events as JSON lines; `flightrec record` stamps,
hash-chains, and canonicalizes them into a sealed-able episode. All
cryptography lives on the Rust side — this module is deliberately boring.

Usage (pipe mode — stdout is the event channel, log to stderr):

    from flightrec_capture import FlightRecorder

    rec = FlightRecorder()
    with rec:
        rec.user_message("refund my order #77")
        rec.tool_call("lookup_order", {"order_id": 77})
        rec.tool_result("lookup_order", ok=True, result={"amount": 420}, latency_ms=48)
        rec.decision("refund", chosen="approve", reason="within policy")
        rec.end("success", success=True, cost_usd=0.021)

    # then:  python3 my_agent.py | flightrec record -o ep.frec --seal --key signer.key.json
    # or:    flightrec record -o ep.frec --seal --key signer.key.json -- python3 my_agent.py

Producer line contract (see docs/SPEC.md):
    {"type": "<event type>", "body": {...}, "ts": "<RFC3339, optional>"}

Large or sensitive payloads: pass `content_ref(blob)` instead of the blob —
the episode then carries a SHA-256 commitment, not the content.
"""

from __future__ import annotations

import hashlib
import json
import sys
from typing import Any, Dict, IO, Optional

__all__ = ["FlightRecorder", "content_ref"]


def content_ref(data) -> Dict[str, Any]:
    """Commit to content without embedding it: {"sha256": ..., "bytes": N}.

    Store the blob wherever you like; the episode proves what it hashed to.
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("content_ref expects str or bytes")
    return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


class FlightRecorder:
    """Writes producer events, one compact JSON object per line."""

    def __init__(self, out: Optional[IO[str]] = None) -> None:
        self._out = out if out is not None else sys.stdout
        self._ended = False

    # -- core ---------------------------------------------------------------

    def emit(self, event_type: str, body: Optional[Dict[str, Any]] = None,
             ts: Optional[str] = None) -> None:
        """Emit one producer event. `ts` only matters with --ts-from-events."""
        if self._ended:
            raise RuntimeError("episode already ended — no events after end()")
        record: Dict[str, Any] = {"type": event_type, "body": body or {}}
        if ts is not None:
            record["ts"] = ts
        # allow_nan=False: NaN/Infinity are not JSON and not evidence.
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"),
                          allow_nan=False)
        self._out.write(line + "\n")
        self._out.flush()
        if event_type == "episode_end":
            self._ended = True

    # -- typed helpers --------------------------------------------------------

    def user_message(self, content: str, **extra: Any) -> None:
        self.emit("user_message", {"content": content, **extra})

    def agent_message(self, content: str, **extra: Any) -> None:
        self.emit("agent_message", {"content": content, **extra})

    def llm_call(self, model: str, input: Any, **extra: Any) -> None:
        self.emit("llm_call", {"model": model, "input": input, **extra})

    def llm_result(self, output: Any, usage: Optional[Dict[str, Any]] = None,
                   latency_ms: Optional[int] = None, **extra: Any) -> None:
        body: Dict[str, Any] = {"output": output, **extra}
        if usage is not None:
            body["usage"] = usage
        if latency_ms is not None:
            body["latency_ms"] = latency_ms
        self.emit("llm_result", body)

    def tool_call(self, tool: str, args: Any, **extra: Any) -> None:
        self.emit("tool_call", {"tool": tool, "args": args, **extra})

    def tool_result(self, tool: str, ok: bool, result: Any = None,
                    error: Any = None, latency_ms: Optional[int] = None,
                    **extra: Any) -> None:
        body: Dict[str, Any] = {"tool": tool, "ok": ok, **extra}
        if result is not None:
            body["result"] = result
        if error is not None:
            body["error"] = error
        if latency_ms is not None:
            body["latency_ms"] = latency_ms
        self.emit("tool_result", body)

    def decision(self, kind: str, chosen: Any, options: Any = None,
                 reason: Optional[str] = None, **extra: Any) -> None:
        body: Dict[str, Any] = {"kind": kind, "chosen": chosen, **extra}
        if options is not None:
            body["options"] = options
        if reason is not None:
            body["reason"] = reason
        self.emit("decision", body)

    def metric(self, name: str, value: Any, **extra: Any) -> None:
        self.emit("metric", {"name": name, "value": value, **extra})

    def annotation(self, author: str, note: str, **extra: Any) -> None:
        self.emit("annotation", {"author": author, "note": note, **extra})

    def error(self, message: str, **extra: Any) -> None:
        self.emit("error", {"message": message, **extra})

    def end(self, status: str, **metrics: Any) -> None:
        """Close the episode. Keyword args become outcome metrics —
        booleans become success proportions in gate statistics."""
        self.emit("episode_end", {"status": status,
                                  "outcome": {"metrics": metrics}})

    # -- context manager: crashes become evidence -----------------------------

    def __enter__(self) -> "FlightRecorder":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc is not None and not self._ended:
            self.error(f"unhandled {exc_type.__name__}: {exc}")
            self.end("error", success=False)
        return False  # never suppress the exception
