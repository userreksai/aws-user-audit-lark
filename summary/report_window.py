"""北京时间日报窗口：前一天 START ≤ 事件时间 < 报表日 END（结束时刻不含）。

Lambda 与汇总端各带一份相同的副本（tests 会校验两份一致），保证两边算出的窗口完全相同。
北京时间自 1991 年起无夏令时；运行环境缺少时区库时用固定 +08:00 兜底。
"""
from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone
import re

DEFAULT_START_TIME = "10:00"
DEFAULT_END_TIME = "10:00"


def beijing_zone():
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo("Asia/Shanghai")
    except Exception:
        return timezone(timedelta(hours=8), "Asia/Shanghai")


BEIJING = beijing_zone()


def parse_clock(value, name="时间"):
    if not isinstance(value, str) or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", value):
        raise ValueError(name + " 必须为 HH:MM，范围 00:00-23:59（北京时间）")
    hour, minute = map(int, value.split(":"))
    return time(hour, minute)


def _aware(now):
    now = now if now is not None else datetime.now(timezone.utc)
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("执行时间必须带时区")
    return now.astimezone(timezone.utc)


def latest_report_date(now=None, end_time=DEFAULT_END_TIME):
    """最近一个已经结束的报表日（北京时间日期）。"""
    local = _aware(now).astimezone(BEIJING)
    ended = local.time() >= parse_clock(end_time, "REPORT_END_TIME")
    return (local.date() if ended else local.date() - timedelta(days=1)).isoformat()


def report_window(day=None, start_time=DEFAULT_START_TIME, end_time=DEFAULT_END_TIME, now=None):
    """返回 (报表日, 开始UTC, 结束UTC)。day 为空时取最近已结束的报表日。"""
    now = _aware(now)
    day = day or latest_report_date(now, end_time)
    try:
        target = date.fromisoformat(day)
    except (TypeError, ValueError):
        raise ValueError("日期必须为 YYYY-MM-DD") from None
    if target.isoformat() != day:
        raise ValueError("日期必须为 YYYY-MM-DD")
    start = datetime.combine(target - timedelta(days=1), parse_clock(start_time, "REPORT_START_TIME"),
                             BEIJING).astimezone(timezone.utc)
    end = datetime.combine(target, parse_clock(end_time, "REPORT_END_TIME"), BEIJING).astimezone(timezone.utc)
    if start >= end:
        raise ValueError("统计开始时刻必须早于结束时刻")
    if end > now:
        raise ValueError(f"报表日 {day} 的统计窗口尚未结束（北京时间 {end_time} 之后才能统计）")
    return day, start, end
