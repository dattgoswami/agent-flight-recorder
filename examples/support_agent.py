#!/usr/bin/env python3
"""A demo support agent ("refund-bot") instrumented with flightrec_capture.

Deterministic by design so the demo reproduces: ticket number + quality level
decide the outcome. --quality poor mis-refunds tickets 2 and 4; --quality good
resolves everything (faster and cheaper) — which is exactly the improvement
the gate demo proves.

Run under the recorder:
    flightrec record -o t3.frec --agent refund-bot -- \
        python3 examples/support_agent.py --ticket 3 --quality poor
"""

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sdk" / "python"))
from flightrec_capture import FlightRecorder  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ticket", type=int, required=True)
    ap.add_argument("--quality", choices=["poor", "good"], default="poor")
    args = ap.parse_args()

    t = args.ticket
    good = args.quality == "good"
    order_id = 7000 + t
    owed = 87 * t  # what the customer is actually owed
    # The poor agent misreads the ledger on tickets 2 and 4 and refunds double.
    refunded = owed if (good or t not in (2, 4)) else owed * 2
    correct = refunded == owed

    model = "claude-sonnet-5" if good else "claude-haiku-4-5"
    cost = round((0.018 + 0.0004 * t) if good else (0.021 + 0.0005 * t), 6)
    latency = (340 + 11 * t) if good else (520 + 17 * t)

    rec = FlightRecorder()
    with rec:
        rec.user_message(f"Ticket #{t}: I returned my order #{order_id} two weeks ago "
                         f"and still have no refund. Please fix this.")
        rec.llm_call(model, f"Triage ticket #{t}: returned order {order_id}, refund missing.")
        time.sleep(0.005)
        rec.llm_result(f"Plan: look up order {order_id}, confirm return received, refund the owed amount.",
                       usage={"input_tokens": 312 + 3 * t, "output_tokens": 74 + t},
                       latency_ms=latency // 2)
        rec.tool_call("lookup_order", {"order_id": order_id})
        time.sleep(0.005)
        rec.tool_result("lookup_order", ok=True,
                        result={"order_id": order_id, "amount_owed": owed,
                                "return_received": True, "currency": "USD"},
                        latency_ms=40 + t)
        rec.decision("refund_amount",
                     chosen=refunded,
                     options=[owed, owed * 2],
                     reason=("ledger amount confirmed" if correct
                             else "misread ledger: applied store-credit doubling rule to a cash refund"))
        rec.tool_call("issue_refund", {"order_id": order_id, "amount": refunded, "currency": "USD"})
        time.sleep(0.005)
        rec.tool_result("issue_refund", ok=True,
                        result={"refund_id": f"rf_{order_id}", "amount": refunded},
                        latency_ms=95 + t)
        rec.agent_message(f"Your refund of ${refunded}.00 for order #{order_id} has been issued.")
        rec.end("success" if correct else "failure",
                success=correct,
                refund_amount_correct=correct,
                cost_usd=cost,
                latency_ms=latency)

    print(f"[refund-bot] ticket {t} handled: refunded ${refunded} (owed ${owed})",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
