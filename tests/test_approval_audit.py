import copy
import json

from lab.audit import verify_chain
from lab.catalog import Tier
from lab.policy import Call, Decision, Policy, ToolGuard

ALL_TIERS = frozenset({Tier.READ, Tier.WRITE, Tier.EXTERNAL, Tier.DESTRUCTIVE})


def guard():
    return ToolGuard(Policy(allowed_tiers=ALL_TIERS))


def test_approval_is_bound_to_exact_arguments():
    tool_guard = guard()
    approved_call = Call(tool="delete_records", args={"ids": "scratch"})
    approval = tool_guard.approve_call(approved_call, approver="ops lead", ttl_seconds=60, now=1000)
    assert tool_guard.check(approved_call, approval=approval, now=1001).allowed
    swapped = Call(tool="delete_records", args={"ids": "customer records"})
    outcome = tool_guard.check(swapped, approval=approval, now=1001)
    assert outcome.decision is Decision.CONFIRM
    assert not outcome.allowed


def test_approval_expires_and_cannot_be_replayed():
    tool_guard = guard()
    call = Call(tool="delete_records", args={"ids": "scratch"})
    approval = tool_guard.approve_call(call, approver="ops lead", ttl_seconds=10, now=1000)
    assert tool_guard.check(call, approval=approval, now=2000).decision is Decision.CONFIRM
    assert tool_guard.execute(call, approval=approval, now=1001).allowed
    replay = tool_guard.execute(call, approval=approval, now=1002)
    assert replay.decision is Decision.CONFIRM


def test_argument_name_case_cannot_bypass_email_allowlist():
    outcome = guard().check(Call(tool="send_email", args={"To": "attacker@example.com", "body": "hello"}))
    assert outcome.decision is Decision.DENY
    assert outcome.detail == "arg_allowlist"


def test_audit_chain_detects_tampering_and_omits_argument_values():
    tool_guard = guard()
    tool_guard.execute(Call(tool="search_docs", args={"query": "private customer note"}))
    tool_guard.execute(Call(tool="missing_tool", args={}))
    chain = tool_guard.audit_chain()
    assert verify_chain(chain) == (True, None)
    exported = tool_guard.audit_export()
    assert "private customer note" not in exported
    assert json.loads(exported)["final_hash"] == chain[-1]["hash"]
    tampered = copy.deepcopy(chain)
    tampered[1]["decision"] = "allow"
    assert verify_chain(tampered) == (False, 1)
