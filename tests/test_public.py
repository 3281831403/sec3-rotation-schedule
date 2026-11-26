"""公开契约测试。"""

from engine.rot.schedule import (
    check_overdue,
    next_rotation,
    parse_schedule,
    schedule_batch,
    severity,
)

DAY = 86400
NOW = 1_800_000_000
SCHEDULE = {"key_type": "rsa", "period_days": 90, "alert": {"channel": "email"}}


def test_parse_schedule_binds_period_to_key_type():
    parsed = parse_schedule({"key_type": "symmetric", "alert": {"channel": "email"}})
    assert parsed["key_type"] == "symmetric"
    assert parsed["period_days"] == 30


def test_next_rotation_rejects_zero_period():
    key = {"id": "k-zero", "last_rotated": NOW - DAY}
    schedule = {"key_type": "rsa", "period_days": 0, "alert": {"channel": "email"}}
    try:
        next_rotation(key, schedule)
        outcome = "computed"
    except ValueError:
        outcome = "rejected"
    assert outcome == "rejected"


def test_overdue_includes_due_endpoint():
    key = {"id": "k-due", "last_rotated": NOW - 90 * DAY}
    assert check_overdue(key, NOW, SCHEDULE) is True


def test_severity_escalates_with_overdue_days():
    assert severity(0) == "warning"
    assert severity(30) == "critical"


def test_batch_checks_each_key_independently():
    keys = [
        {"id": "fresh", "last_rotated": NOW - DAY},
        {"id": "late", "last_rotated": NOW - 100 * DAY},
    ]
    report = schedule_batch(keys, NOW, SCHEDULE)
    assert report["results"]["fresh"]["overdue"] is False
    assert report["results"]["late"]["overdue"] is True
    assert report["overdue"] == ["late"]