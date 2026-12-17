"""Approvals bound to one exact tool call.

Approving a tool name is not approving a call. A person who approves
deleting a scratch file has not approved deleting a credential file with
the same tool. An approval therefore carries a fingerprint of the tool
name and canonical arguments, an expiry, and a single use identity that
the issuing guard remembers.

Limits. This is an in process model. It does not authenticate the
approver, and a process that can forge guard state can forge approvals.
A production system should sign approvals and store used identities in
durable storage.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass


def call_fingerprint(tool, args):
    payload = json.dumps(
        {"tool": tool, "args": args},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode()).hexdigest()


@dataclass(frozen=True)
class Approval:
    approval_id: str
    tool: str
    fingerprint: str
    approver: str
    issued_at: float
    expires_at: float

    def problem_for(self, tool, args, now=None):
        moment = time.time() if now is None else now
        if moment > self.expires_at:
            return "approval has expired"
        if tool != self.tool:
            return "approval was issued for a different tool"
        if call_fingerprint(tool, args) != self.fingerprint:
            return "approval was issued for different arguments"
        return None


def issue_approval(tool, args, approver, ttl_seconds=300, now=None):
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive")
    if not str(approver).strip():
        raise ValueError("approver must be named")
    moment = time.time() if now is None else now
    return Approval(
        approval_id=secrets.token_hex(16),
        tool=tool,
        fingerprint=call_fingerprint(tool, args),
        approver=str(approver),
        issued_at=moment,
        expires_at=moment + ttl_seconds,
    )
