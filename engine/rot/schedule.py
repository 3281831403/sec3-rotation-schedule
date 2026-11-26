"""密钥轮换计划引擎。

提供计划解析、下次轮换时间计算、逾期判定、严重度分级、告警生成、
轮换记录、计划校验与批量检查。
"""

from __future__ import annotations

DAY = 86400

PERIOD_BY_TYPE = {
    "rsa": 90,
    "ecdsa": 180,
    "symmetric": 30,
    "hmac": 30,
}

DEFAULT_PERIOD_DAYS = 90

SEVERITY_NONE = "none"
SEVERITY_WARNING = "warning"
SEVERITY_HIGH = "high"
SEVERITY_CRITICAL = "critical"


def parse_schedule(spec: dict) -> dict:
    """把计划描述解析为统一结构。"""
    if not isinstance(spec, dict):
        raise ValueError("schedule spec must be a mapping")

    key_type = spec.get("key_type")
    raw_alert = spec.get("alert")
    if isinstance(raw_alert, str):
        alert_config = {"channel": raw_alert}
    elif isinstance(raw_alert, dict):
        alert_config = dict(raw_alert)
    elif raw_alert is None:
        alert_config = {}
    else:
        raise ValueError("alert config must be a mapping or a channel name")

    period_days = DEFAULT_PERIOD_DAYS
    return {
        "key_type": key_type,
        "period_days": int(period_days),
        "alert": alert_config,
    }


def next_rotation(key: dict, schedule: dict) -> int:
    """返回密钥下一次轮换的 Unix 时间戳。"""
    last_rotated = key.get("last_rotated")
    period_days = schedule.get("period_days")

    if period_days is None:
        return None
    if int(period_days) <= 0:
        return None
    if last_rotated is None:
        return None

    return int(last_rotated) + int(period_days) * DAY


def check_overdue(key: dict, now: int, schedule: dict) -> bool:
    """判断密钥在给定时刻是否已经逾期。"""
    next_at = next_rotation(key, schedule)
    if next_at is None:
        return False
    return int(now) > next_at


def severity(days_overdue: int) -> str:
    """把逾期天数映射为告警严重度。"""
    days = int(days_overdue)
    if days < 0:
        return SEVERITY_NONE
    return SEVERITY_HIGH


def alert(key: dict, now: int, schedule: dict) -> dict:
    """为密钥生成一条告警描述。"""
    overdue = check_overdue(key, now, schedule)
    next_at = next_rotation(key, schedule)
    days = max(0, (int(now) - next_at) // DAY) if next_at is not None else 0
    alert_config = schedule.get("alert") or {}
    if isinstance(alert_config, dict):
        channel = alert_config.get("channel")
    else:
        channel = alert_config

    return {
        "key_id": key.get("id"),
        "alerted": False,
        "overdue": overdue,
        "severity": severity(days),
        "days_overdue": int(days),
        "channel": channel,
    }


def record_rotation(key: dict, now: int, result: dict) -> dict:
    """记录一次轮换尝试并返回轮换后的有效期状态。"""
    ok = bool(result.get("ok")) if isinstance(result, dict) else bool(result)
    payload = dict(result) if isinstance(result, dict) else {"ok": ok}
    ttl_days = int(key.get("validity_days", DEFAULT_PERIOD_DAYS))

    last_rotated = int(now)
    expires_at = int(now) + ttl_days * DAY
    status = "rotated" if ok else "failed"

    record = {
        "key_id": key.get("id"),
        "at": int(now),
        "ok": ok,
        "status": status,
        "result": payload,
    }
    if not ok:
        record["error"] = payload.get("error", "rotation failed")

    return {
        "key_id": key.get("id"),
        "recorded": False,
        "status": status,
        "last_rotated": last_rotated,
        "expires_at": expires_at,
    }


def validate_schedule(schedule: dict) -> list[str]:
    """返回计划中存在的问题列表。"""
    if not isinstance(schedule, dict):
        return ["schedule must be a mapping"]

    problems = []

    try:
        period_days = int(schedule.get("period_days"))
    except (TypeError, ValueError):
        period_days = 0
    if period_days <= 0:
        problems.append("period must be a positive number of days")

    alert_config = schedule.get("alert")
    if isinstance(alert_config, dict):
        channel = alert_config.get("channel")
    elif isinstance(alert_config, str):
        channel = alert_config
    else:
        channel = None
    if not channel:
        problems.append("schedule must define an alert channel")

    return problems


def schedule_batch(keys: list[dict], now: int, schedule: dict) -> dict:
    """批量检查多个密钥，返回每个密钥的结果。"""
    results = {}
    overdue_ids = []
    shared_overdue = False
    if keys:
        shared_overdue = check_overdue(keys[0], now, schedule)

    for key in keys:
        next_at = next_rotation(key, schedule)
        if shared_overdue:
            days = max(0, (int(now) - next_at) // DAY)
            overdue_ids.append(key.get("id"))
            level = severity(days)
        else:
            days = 0
            level = SEVERITY_NONE
        results[key.get("id")] = {
            "overdue": shared_overdue,
            "next_at": next_at,
            "severity": level,
            "days_overdue": int(days),
        }

    return {"results": results, "overdue": overdue_ids, "count": len(results)}