"""Regressions for defects found in the 2026-12-31 review: enforcement, limits, kill switch."""

from ipaddress import IPv4Address

from test_policy import ATTACKER, intent, svc  # noqa: F401  (svc is the fixture)

from afw.domain.policy import OperatingMode, PolicyKind, PolicyOrigin, PolicyState

SRC = IPv4Address(ATTACKER)


def test_monitor_record_does_not_block_enforcement_after_switching_to_auto(svc):  # noqa: F811
    service, backend, settings = svc
    settings.set_mode(OperatingMode.MONITOR, "test")
    recorded = service.submit(intent(origin=PolicyOrigin.AI))
    assert recorded.state is PolicyState.VALIDATED
    assert service.has_active(SRC, {PolicyKind.SOURCE_BLOCK})  # deduplicated while monitoring

    settings.set_mode(OperatingMode.AUTO, "test")
    assert not service.has_active(SRC, {PolicyKind.SOURCE_BLOCK})
    enforced = service.submit(intent(origin=PolicyOrigin.AI))
    assert enforced.policy_id != recorded.policy_id
    assert SRC in backend.observe().blocked_sources
    assert service.repo.get(recorded.policy_id).state is PolicyState.SUPERSEDED


def test_longer_operator_block_replaces_a_short_ai_block_without_a_gap(svc, clock):  # noqa: F811
    service, backend, _ = svc
    ai = service.submit(intent(origin=PolicyOrigin.AI, duration=120))
    human = service.submit(intent(origin=PolicyOrigin.OPERATOR, duration=3600))
    assert human.policy_id != ai.policy_id
    assert service.repo.get(ai.policy_id).state is PolicyState.SUPERSEDED
    clock.advance(600)
    service.reconcile()
    assert SRC in backend.observe().blocked_sources


def test_shorter_operator_request_keeps_the_existing_block(svc):  # noqa: F811
    service, _, _ = svc
    ai = service.submit(intent(origin=PolicyOrigin.AI, duration=300))
    assert (
        service.submit(intent(origin=PolicyOrigin.OPERATOR, duration=60)).policy_id == ai.policy_id
    )


def test_watch_entries_do_not_use_up_the_enforcement_limit(svc):  # noqa: F811
    service, backend, _ = svc
    for i in range(service.validator.cfg.safety.max_active_policies):
        service.submit(intent(kind=PolicyKind.WATCH, ip=f"10.77.20.{i + 20}"))
    blocked = service.submit(intent(origin=PolicyOrigin.OPERATOR))
    assert blocked.state is not PolicyState.REJECTED, blocked.validation_notes
    assert SRC in backend.observe().blocked_sources
