"""Audit Event REST API Router for SOC visibility.

Exposes audit data through FastAPI endpoints with filtering,
pagination, and JSON export for SOC analysts.

Issue: #191
Owner: BlessingOUdoh-ui (SOC Lead)
Track: Audit API & SOC Visibility (Month 2)
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Query

router = APIRouter(prefix="/audit", tags=["Audit"])

# In-memory store for demo; replace with DB query in production
_audit_store: List[Dict[str, Any]] = []


def register_event(event: Dict[str, Any]) -> None:
    """Register an audit event into the queryable store."""
    _audit_store.append(event)


@router.get("/events", response_model=List[Dict[str, Any]])
async def list_audit_events(
    actor: Optional[str] = Query(None, description="Filter by user ID"),
    action: Optional[str] = Query(None, description="Filter by action type"),
    result: Optional[str] = Query(None, description="Filter by result"),
    date_from: Optional[datetime] = Query(None, description="Start date (ISO format)"),
    date_to: Optional[datetime] = Query(None, description="End date (ISO format)"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    """List audit events with optional filtering and pagination.

    Returns:
        List of matching audit events
    """
    results = _audit_store.copy()

    if actor:
        results = [e for e in results if e.get("user_id") == actor]
    if action:
        results = [e for e in results if action.lower() in e.get("action", "").lower()]
    if result:
        results = [e for e in results if e.get("result") == result]
    if date_from:
        results = [e for e in results if _parse_time(e.get("timestamp")) >= date_from]
    if date_to:
        results = [e for e in results if _parse_time(e.get("timestamp")) <= date_to]

    results.sort(key=lambda e: _parse_time(e.get("timestamp")), reverse=True)
    return results[offset : offset + limit]


@router.get("/events/{event_id}", response_model=Dict[str, Any])
async def get_audit_event(event_id: str):
    """Retrieve a single audit event by ID.

    Raises:
        HTTPException 404 if event not found
    """
    for event in _audit_store:
        if event.get("event_id") == event_id:
            return event
    raise HTTPException(status_code=404, detail="Audit event not found")


@router.get("/summary")
async def audit_summary():
    """Return aggregate audit statistics for SOC dashboard."""
    total = len(_audit_store)
    actors = set(e.get("user_id") for e in _audit_store)
    actions: Dict[str, int] = {}
    results: Dict[str, int] = {}
    for e in _audit_store:
        action_type = e.get("action", "UNKNOWN").split(":")[0]
        actions[action_type] = actions.get(action_type, 0) + 1
        results[e.get("result", "UNKNOWN")] = results.get(e.get("result", "UNKNOWN"), 0) + 1

    return {
        "total_events": total,
        "unique_actors": len(actors),
        "actions": actions,
        "results": results,
    }


@router.get("/export")
async def export_events(
    date_from: Optional[datetime] = Query(None),
    date_to: Optional[datetime] = Query(None),
    format: str = Query("json", regex="^(json|csv)$"),
):
    """Export filtered audit events for compliance reporting.

    Args:
        date_from: Start date filter
        date_to: End date filter
        format: Export format (json or csv)

    Returns:
        Filtered events in requested format
    """
    results = _audit_store.copy()
    if date_from:
        results = [e for e in results if _parse_time(e.get("timestamp")) >= date_from]
    if date_to:
        results = [e for e in results if _parse_time(e.get("timestamp")) <= date_to]

    if format == "json":
        return {"events": results, "count": len(results)}
    # CSV stub — full implementation would use csv module
    return {"format": "csv", "count": len(results), "note": "Use /events with client-side export"}


def _parse_time(ts: Any) -> datetime:
    """Parse timestamp string or return epoch."""
    if isinstance(ts, datetime):
        return ts
    if isinstance(ts, str):
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return datetime(1970, 1, 1)
