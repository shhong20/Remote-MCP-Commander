"""Report transport acceptance, never child consumption or automatic replay."""
from typing import Literal


def input_receipt(
    requested: int, accepted: int = 0, *, timed_out: bool = False,
    uncertain: bool = False,
) -> dict:
    if not 0 <= accepted <= requested:
        raise ValueError("invalid accepted input count")
    status: Literal["complete", "partial", "not_sent", "uncertain"]
    if uncertain:
        status = "uncertain"
    elif accepted and accepted == requested:
        status = "complete"
    elif accepted:
        status = "partial"
    else:
        status = "not_sent"
    return {
        "requested_bytes": requested, "accepted_bytes": accepted,
        "delivery_status": status, "timed_out": timed_out,
    }
