"""密钥轮换计划引擎。

提供计划解析、下次轮换时间计算、逾期判定、严重度分级、告警生成、
轮换记录、计划校验与批量检查。

核心不变量：
* 不存在没有下一次轮换时间的密钥——缺少 ``last_rotated`` 或周期非法时
  直接抛出 ``ValueError``，而不是静默返回 ``None`` / 永不逾期；
* 逾期密钥一定产生 ``alerted is True`` 的告警，并进入批量报告的
  ``overdue`` 列表。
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

# 逾期天数升级阈值：当天（0-6）warning，满 7 天 high，满 30 天 critical。
HIGH_AFTER_DAYS = 7
CRITICAL_AFTER_DAYS = 30


def parse_schedule(spec: dict) -> dict:
    """把计划描述解析为统一结构。

    轮换周期与密钥类型绑定：未显式给出 ``period_days`` 时，按
    ``key_type`` 从 :data:`PERIOD_BY_TYPE` 取默认周期；显式给出的
    正整数周期优先（允许针对个别密钥覆盖）。
    """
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

    raw_period = spec.get("period_days")
    if raw_period is None:
        period_days = PERIOD_BY_TYPE.get(key_type, DEFAULT_PERIOD_DAYS)
    else:
        period_days = raw_period

    return {
        "key_type": key_type,
        "period_days": int(period_days),
        "alert": alert_config,
    }


def _period_days(schedule: dict) -> int:
    if not isinstance(schedule, dict):
        raise ValueError("schedule must be a mapping")
    period_days = schedule.get("period_days")
    if period_days is None:
        # 允许直接传入与密钥类型绑定的计划而不必先 parse_schedule。
        key_type = schedule.get("key_type")
        if key_type in PERIOD_BY_TYPE:
            return PERIOD_BY_TYPE[key_type]
        raise ValueError("schedule must define period_days or a supported key_type")
    try:
        period = int(period_days)
    except (TypeError, ValueError) as exc:
        raise ValueError("period_days must be a positive number of days") from exc
    if period <= 0:
        raise ValueError("period_days must be a positive number of days")
    return period


def next_rotation(key: dict, schedule: dict) -> int:
    """返回密钥下一次轮换的 Unix 时间戳。

    不变量“不存在无轮换时间的密钥”在这里强制：周期非法或密钥缺少
    ``last_rotated`` 时抛出 :class:`ValueError`，绝不返回 ``None``。
    """
    if not isinstance(key, dict):
        raise ValueError("key must be a mapping")

    period_days = _period_days(schedule)

    last_rotated = key.get("last_rotated")
    if last_rotated is None:
        raise ValueError("key must define last_rotated")
    try:
        last = int(last_rotated)
    except (TypeError, ValueError) as exc:
        raise ValueError("last_rotated must be a Unix timestamp") from exc

    return last + period_days * DAY


def check_overdue(key: dict, now: int, schedule: dict) -> bool:
    """判断密钥在给定时刻是否已经逾期。

    到期时刻本身（``now == next_rotation``）即视为逾期，包含端点。
    """
    next_at = next_rotation(key, schedule)
    return int(now) >= next_at


def severity(days_overdue: int) -> str:
    """把逾期天数映射为告警严重度。

    ``<0`` 表示尚未逾期（``none``）；逾期当天为 ``warning``；
    满 7 天升级为 ``high``；满 30 天升级为 ``critical``。
    """
    days = int(days_overdue)
    if days < 0:
        return SEVERITY_NONE
    if days >= CRITICAL_AFTER_DAYS:
        return SEVERITY_CRITICAL
    if days >= HIGH_AFTER_DAYS:
        return SEVERITY_HIGH
    return SEVERITY_WARNING


def _alert_channel(schedule: dict):
    alert_config = schedule.get("alert") if isinstance(schedule, dict) else None
    if isinstance(alert_config, dict):
        return alert_config.get("channel")
    return alert_config


def alert(key: dict, now: int, schedule: dict) -> dict:
    """为密钥生成一条告警描述。

    逾期密钥一定得到 ``alerted is True`` 的告警，并按逾期天数确定
    严重度；未逾期密钥不告警（``alerted is False``、``severity``
    为 ``none``）。
    """
    next_at = next_rotation(key, schedule)
    overdue = int(now) >= next_at
    channel = _alert_channel(schedule)

    if overdue:
        days = max(0, (int(now) - next_at) // DAY)
        level = severity(days)
        alerted = True
    else:
        days = 0
        level = SEVERITY_NONE
        alerted = False

    return {
        "key_id": key.get("id"),
        "alerted": alerted,
        "overdue": overdue,
        "severity": level,
        "days_overdue": int(days),
        "channel": channel,
    }


def record_rotation(key: dict, now: int, result: dict) -> dict:
    """记录一次轮换尝试并返回轮换后的有效期状态。

    无论成功还是失败，本次尝试都会留下一条记录（``recorded is True``
    且返回体含 ``record``）。只有成功的轮换才允许把轮换时间推进到
    ``now`` 并顺延有效期；轮换失败时保留密钥原有的
    ``last_rotated`` / ``expires_at``，绝不延长原密钥有效期。
    """
    ok = bool(result.get("ok")) if isinstance(result, dict) else bool(result)
    payload = dict(result) if isinstance(result, dict) else {"ok": ok}
    ttl_days = int(key.get("validity_days", DEFAULT_PERIOD_DAYS))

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

    if ok:
        last_rotated = int(now)
        expires_at = int(now) + ttl_days * DAY
    else:
        # 失败不得移动 last_rotated，也不得延长 expires_at。
        last_rotated = key.get("last_rotated")
        expires_at = key.get("expires_at")
        if expires_at is None and last_rotated is not None:
            expires_at = int(last_rotated) + ttl_days * DAY

    return {
        "key_id": key.get("id"),
        "recorded": True,
        "status": status,
        "record": record,
        "last_rotated": last_rotated,
        "expires_at": expires_at,
    }


def validate_schedule(schedule: dict) -> list[str]:
    """返回计划中存在的问题列表。"""
    if not isinstance(schedule, dict):
        return ["schedule must be a mapping"]

    problems = []

    key_type = schedule.get("key_type")
    if not key_type:
        problems.append("schedule must bind a key type")
    elif key_type not in PERIOD_BY_TYPE:
        problems.append(f"unknown key type: {key_type}")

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
    """批量检查多个密钥，返回每个密钥的结果。

    每个密钥都基于自身的 ``last_rotated`` 独立判定，绝不复用第一个
    密钥的逾期状态。
    """
    results = {}
    overdue_ids = []

    for key in keys:
        next_at = next_rotation(key, schedule)
        is_overdue = int(now) >= next_at

        if is_overdue:
            days = max(0, (int(now) - next_at) // DAY)
            level = severity(days)
            overdue_ids.append(key.get("id"))
        else:
            days = 0
            level = SEVERITY_NONE

        results[key.get("id")] = {
            "overdue": is_overdue,
            "next_at": next_at,
            "severity": level,
            "days_overdue": int(days),
        }

    return {"results": results, "overdue": overdue_ids, "count": len(results)}
