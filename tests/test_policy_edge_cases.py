"""Edge case tests for tool permission decisions."""

from lab.catalog import Tier
from lab.policy import Call, Decision, Policy, ToolGuard

ALL_TIERS = frozenset({Tier.READ, Tier.WRITE, Tier.EXTERNAL, Tier.DESTRUCTIVE})


def guard(**changes):
    values = {"allowed_tiers": ALL_TIERS}
    values.update(changes)
    return ToolGuard(Policy(**values))


def test_unknown_tool_is_denied():
    outcome = guard().check(Call(tool="missing_tool", args={}))
    assert outcome.decision is Decision.DENY
    assert outcome.detail == "unknown_tool"


def test_disallowed_tier_is_denied():
    tool_guard = ToolGuard(Policy(allowed_tiers=frozenset({Tier.READ})))
    outcome = tool_guard.check(Call(tool="send_email", args={"to": "support@shop.example", "body": "hello"}))
    assert outcome.decision is Decision.DENY
    assert outcome.detail == "tier_not_allowed"


def test_destructive_tool_needs_confirmation():
    outcome = guard().check(Call(tool="delete_records", args={"ids": "scratch"}))
    assert outcome.decision is Decision.CONFIRM
    assert not outcome.allowed


def test_arg_pattern_are_denied():
    outcome = guard().check(Call(tool="search_docs", args={"query": "policy; rm -rf /"}))
    assert outcome.decision is Decision.DENY
    assert outcome.detail == "arg_pattern"


def test_call_budget_is_enforced():
    tool_guard = guard(max_total_calls=1)
    assert tool_guard.execute(Call(tool="search_docs", args={"query": "policy"})).allowed
    outcome = tool_guard.execute(Call(tool="search_docs", args={"query": "policy"}))
    assert outcome.decision is Decision.DENY
    assert outcome.detail == "budget_exhausted"
