"""Edge case tests for permission decisions."""

from dataclasses import FrozenInstanceError

import pytest

from lab.policy import Effect, Policy, Rule, Scope


def test_empty_policy_denies_by_default():
    decision = Policy().check("send_email", Scope.WRITE)

    assert bool(decision) is False
    assert decision.effect is Effect.DENY
    assert decision.rule == "default_deny"


def test_taint_guard_beats_wildcard_allow_on_writes():
    policy = Policy([Rule("*", Scope.WRITE, Effect.ALLOW)])

    decision = policy.check(
        "send_email", Scope.WRITE, tainted={"recipient"}
    )

    assert decision.effect is Effect.DENY
    assert decision.rule == "taint_guard"


def test_taint_guard_does_not_block_reads():
    policy = Policy([Rule("*", Scope.READ, Effect.ALLOW)])

    decision = policy.check(
        "search", Scope.READ, tainted={"recipient"}
    )

    assert bool(decision) is True
    assert decision.rule == "*"


def test_non_sensitive_tainted_field_does_not_trigger_guard():
    policy = Policy([Rule("send_email", Scope.WRITE, Effect.ALLOW)])

    decision = policy.check(
        "send_email", Scope.WRITE, tainted={"body"}
    )

    assert decision.effect is Effect.ALLOW


def test_taint_reason_names_first_sensitive_field_alphabetically():
    decision = Policy().check(
        "pay", Scope.WRITE, tainted={"recipient", "amount"}
    )

    assert "amount" in decision.reason


def test_rules_are_immutable():
    rule = Rule("search", Scope.READ, Effect.ALLOW)

    with pytest.raises(FrozenInstanceError):
        rule.effect = Effect.DENY


def test_unknown_scope_and_effect_are_rejected():
    with pytest.raises(ValueError):
        Scope("admin")
    with pytest.raises(ValueError):
        Effect("maybe")
