# flightrec-capture

The Python event emitter for the [Agent Flight Recorder](https://github.com/dattgoswami/agent-flight-recorder).
One file, no dependencies.

It only writes events, as JSON lines on stdout. The `flightrec` command-line tool chains, signs and
verifies them, so you need that too.

```python
from flightrec_capture import FlightRecorder

rec = FlightRecorder()
with rec:
    rec.tool_call("lookup_order", {"order_id": 77})
    rec.tool_result("lookup_order", ok=True, result={"amount": 420}, latency_ms=48)
    rec.end("success", success=True)
```

```bash
flightrec keygen -o signer.key.json
flightrec record -o ep.frec --seal --key signer.key.json -- python3 my_agent.py
flightrec verify ep.frec --pubkey signer.pub.json
```

Stdout is the event channel, so send your agent's own logging to stderr.
