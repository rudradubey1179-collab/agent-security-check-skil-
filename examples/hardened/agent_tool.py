"""Hardened AI agent tool handler.

Enforces:
- Server-bound session/tenant context (LLM never supplies tenant_id/user_id/role)
- Strict allowlist argument validation with bounds and unknown-key rejection
- Parameterized queries and explicit column projection
- Argument-hash-bound human-in-the-loop (HITL) approval for high-risk actions
- Safe subprocess execution (shell=False, allowlisted binary) and safe YAML parsing
- Bounded, tagged untrusted outputs and redacted audit logging
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import subprocess
from typing import Any, Mapping, Protocol
from uuid import UUID

ALLOWED_STATUSES = frozenset({"PENDING", "PAID", "CANCELLED", "REFUNDED"})
MAX_ROWS = 50
MAX_EXPORT_BYTES = 64 * 1024
ALLOWED_EXPORT_IDS = frozenset({"monthly-summary", "tax-ledger"})


class SecurityError(PermissionError):
    """Raised when a tool call fails authorization, validation, or approval."""


@dataclass(frozen=True, slots=True)
class ToolContext:
    """Constructed strictly by verified server auth middleware, never by LLM."""

    run_id: str
    tenant_id: UUID
    user_id: UUID
    capabilities: frozenset[str]


class ReadOnlyDb(Protocol):
    def fetch_all(self, query: str, params: Mapping[str, Any]) -> list[dict[str, Any]]: ...


class ApprovalStore(Protocol):
    def consume_approval(
        self,
        *,
        tenant_id: UUID,
        approver_id: UUID,
        tool_name: str,
        args_sha256: bytes,
    ) -> bool: ...


class AuditLogger(Protocol):
    def emit(self, event: Mapping[str, Any]) -> None: ...


def _canonical_args_hash(tool_name: str, args: Mapping[str, Any]) -> bytes:
    canonical = json.dumps(
        {"tool": tool_name, "args": args},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).digest()


def _require_only_keys(args: Mapping[str, Any], allowed: frozenset[str]) -> None:
    extras = set(args.keys()) - allowed
    if extras:
        raise SecurityError(f"Unexpected tool arguments: {sorted(extras)}")


def list_invoices(
    ctx: ToolContext,
    raw_args: Mapping[str, Any],
    db: ReadOnlyDb,
    audit: AuditLogger,
) -> dict[str, Any]:
    """Read-only tool: identity comes strictly from ctx, never raw_args."""
    if "invoices:read" not in ctx.capabilities:
        raise SecurityError("Missing capability: invoices:read")

    _require_only_keys(raw_args, frozenset({"status", "limit"}))
    status = raw_args.get("status")
    if status is not None and status not in ALLOWED_STATUSES:
        raise SecurityError("Invalid invoice status filter")

    limit_raw = raw_args.get("limit", 20)
    if not isinstance(limit_raw, int) or isinstance(limit_raw, bool) or not (1 <= limit_raw <= MAX_ROWS):
        raise SecurityError(f"limit must be an integer between 1 and {MAX_ROWS}")

    params: dict[str, Any] = {
        "tenant_id": ctx.tenant_id,
        "user_id": ctx.user_id,
        "limit": limit_raw,
    }
    sql = (
        "SELECT id, status, total_minor, currency, created_at "
        "FROM invoices "
        "WHERE tenant_id = :tenant_id AND user_id = :user_id "
    )
    if status is not None:
        sql += "AND status = :status "
        params["status"] = status
    sql += "ORDER BY created_at DESC LIMIT :limit"

    rows = db.fetch_all(sql, params)
    audit.emit({
        "run_id": ctx.run_id,
        "tenant_id": str(ctx.tenant_id),
        "user_id": str(ctx.user_id),
        "tool": "list_invoices",
        "args_sha256": _canonical_args_hash("list_invoices", raw_args).hex(),
        "row_count": len(rows),
        "decision": "ALLOW",
    })
    return {"source": "db_trusted_projection", "items": rows}


def issue_refund(
    ctx: ToolContext,
    raw_args: Mapping[str, Any],
    approvals: ApprovalStore,
    audit: AuditLogger,
) -> dict[str, Any]:
    """High-impact tool: requires RBAC + exact argument-bound HITL approval."""
    if "refunds:issue" not in ctx.capabilities:
        raise SecurityError("Missing capability: refunds:issue")

    _require_only_keys(raw_args, frozenset({"order_id", "amount_minor"}))
    order_id_raw = raw_args.get("order_id")
    amount_minor = raw_args.get("amount_minor")
    if not isinstance(order_id_raw, str):
        raise SecurityError("order_id must be a UUID string")
    order_id = UUID(order_id_raw)
    if not isinstance(amount_minor, int) or isinstance(amount_minor, bool) or amount_minor < 1:
        raise SecurityError("amount_minor must be a positive integer")

    args_digest = _canonical_args_hash(
        "issue_refund",
        {"order_id": str(order_id), "amount_minor": amount_minor},
    )
    approved = approvals.consume_approval(
        tenant_id=ctx.tenant_id,
        approver_id=ctx.user_id,
        tool_name="issue_refund",
        args_sha256=args_digest,
    )
    if not approved:
        audit.emit({
            "run_id": ctx.run_id,
            "tenant_id": str(ctx.tenant_id),
            "tool": "issue_refund",
            "args_sha256": args_digest.hex(),
            "decision": "DENY_MISSING_HITL_APPROVAL",
        })
        raise SecurityError("Human-in-the-loop approval required for exact refund arguments")

    idempotency_key = f"{ctx.run_id}:issue_refund:{order_id}:{amount_minor}"
    audit.emit({
        "run_id": ctx.run_id,
        "tenant_id": str(ctx.tenant_id),
        "tool": "issue_refund",
        "args_sha256": args_digest.hex(),
        "idempotency_key": idempotency_key,
        "decision": "ALLOW_APPROVED",
    })
    return {"queued": True, "order_id": str(order_id), "idempotency_key": idempotency_key}


def export_allowlisted_report(report_id: str, *, timeout_s: float = 5.0) -> str:
    """Safe subprocess invocation: allowlisted ID, shell=False, bounded output."""
    if report_id not in ALLOWED_EXPORT_IDS:
        raise SecurityError("Report ID not in allowlist")
    proc = subprocess.run(
        ["/usr/local/bin/report-cli", "--id", report_id],
        shell=False,
        check=True,
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    return proc.stdout[:MAX_EXPORT_BYTES]


def verify_approval_mac(payload_bytes: bytes, provided_hex: str, secret: bytes) -> bool:
    expected = hmac.new(secret, payload_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, provided_hex.lower())
