"""Shared result semantics; legacy finding/vulnerable booleans remain available."""
from typing import Any

STATUSES = ("error", "confirmed", "potential", "inconclusive", "no_finding")


def finalize_check(result: dict[str, Any]) -> dict[str, Any]:
    rows = result.setdefault("results", [])
    for row in rows:
        if row.get("error"):
            row["status"] = "error"
        else:
            row.setdefault("status", "confirmed" if row.get("vulnerable") else "no_finding")
        row["vulnerable"] = row["status"] == "confirmed"
    errors = sum(row["status"] == "error" for row in rows) + int(bool(result.get("error")))
    statuses = {row["status"] for row in rows}
    if errors:
        statuses.add("error")
    # Compatibility for third-party checks that only return finding.
    if result.get("finding"):
        statuses.add("confirmed")
    result["finding"] = "confirmed" in statuses
    result["potential_finding"] = "potential" in statuses
    result["inconclusive"] = "inconclusive" in statuses or not rows and not statuses
    result["error_count"] = errors
    result["status"] = next((status for status in STATUSES if status in statuses), "inconclusive")
    return result
