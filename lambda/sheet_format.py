"""Lark 工作表数据格式：Lambda 写入与汇总端读取共用（两份副本必须一致，tests 会校验）。

每个工作表（01、02 ...）只保存一个 AWS 账号当日的日报窗口，每次运行整表覆盖：

    第 1 行   A1 = AUDIT_META      B1 = 元数据 JSON      C1 = 人工可读状态
    第 2 行   列标题（见 COLUMNS）
    第 3 行起 每行一个已去重、已按查看规则过滤的 CloudTrail 事件（用户全部操作信息）

元数据 status：writing（写入中）/ done（写入完成）。汇总端只接受 done，并核对 event_rows、
分类计数、失败数与实际行数一致；任何不一致都按“不完整”处理，不会当成 0 次操作。
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json

SCHEMA = "aws-user-audit-lark/v1"
META_MARKER = "AUDIT_META"
CATEGORIES = ("新增", "修改", "删除", "Secrets Manager 查看", "登录信息", "其他操作")
JSON_LIMIT = 40_000
TRUNCATED = "…[内容过长已截断，完整内容请按事件ID在 CloudTrail 查询]"

# (字段, 列标题, 单元格最大字符数, 是否 JSON)
COLUMNS = (
    ("event_id", "事件ID", 200, False),
    ("time_local", "操作时间(北京)", 40, False),
    ("time_utc", "操作时间(UTC)", 40, False),
    ("region", "区域", 40, False),
    ("actor", "操作者", 1024, False),
    ("identity_type", "身份类型", 60, False),
    ("identity", "身份详情", 6000, True),
    ("source", "服务", 256, False),
    ("event_name", "API", 256, False),
    ("event_type", "事件类型", 100, False),
    ("category", "分类", 40, False),
    ("classification_basis", "分类依据", 600, False),
    ("operation_kind", "操作类型", 60, False),
    ("description", "操作说明", 800, False),
    ("event_label", "中文事件", 800, False),
    ("translation_status", "翻译状态", 40, False),
    ("operation_reference", "官方说明链接", 600, False),
    ("api_description", "AWS API 说明", 800, False),
    ("result", "请求结果", 200, False),
    ("failed", "失败", 4, False),
    ("error_code", "错误码", 300, False),
    ("error_message", "错误信息", 2000, False),
    ("parameter_summary", "参数摘要", 2000, False),
    ("parameters", "请求参数(脱敏)", JSON_LIMIT, True),
    ("response", "响应字段(脱敏)", JSON_LIMIT, True),
    ("resources", "资源", 4000, False),
    ("login_details", "登录信息", 2000, True),
    ("source_ip", "来源IP", 100, False),
    ("user_agent", "UserAgent", 1000, False),
)
FIELDS = tuple(column[0] for column in COLUMNS)
HEADER = [column[1] for column in COLUMNS]
WIDTH = len(COLUMNS)
META_WIDTH = 3
_TRUE, _FALSE = "是", "否"
_MAX_META_CHARS = 200_000
_META_KEYS = (
    "audit_date", "timezone", "account_id", "account_name", "account_tag", "window_mode",
    "period_label", "window_hours", "window_start_local", "window_end_local_exclusive",
    "window_start_utc", "window_end_utc_exclusive", "generated_at", "data_mode", "complete",
    "scope", "regions", "errors", "warnings", "region_stats", "input_records", "ignored_read_events",
    "duplicates_removed", "outside_window", "total", "failed_or_partial", "counts", "count_note",
)


class SheetFormatError(ValueError):
    """工作表内容与约定格式不一致。"""


def _clean(text):
    return "".join(char if ord(char) >= 32 or char in "\n\t" else " " for char in text)


def _cell(value, limit, is_json):
    if is_json:
        text = "" if value is None else json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    else:
        text = "" if value is None else str(value)
    text = _clean(text)
    if len(text) > limit:
        text = text[:limit - len(TRUNCATED)] + TRUNCATED
    # 防止以 = 开头的内容被表格当成公式。
    return "'" + text if text.startswith("=") else text


def _uncell(text, is_json):
    text = text[1:] if text.startswith("'=") else text
    if not is_json:
        return text
    if text == "":
        return None
    try:
        return json.loads(text)
    except ValueError:
        return text  # 被截断的 JSON 保留原文


def event_to_row(event):
    values = dict(event)
    identity = event.get("identity") if isinstance(event.get("identity"), dict) else {}
    values["identity_type"] = identity.get("type", "")
    resources = event.get("resources") or []
    values["resources"] = "\n".join(str(item) for item in resources) if isinstance(resources, list) else resources
    values["failed"] = _TRUE if event.get("failed") is True else _FALSE
    return [_cell(values.get(field), limit, is_json) for field, _, limit, is_json in COLUMNS]


def row_to_event(row, account_id):
    row = list(row) + [""] * (WIDTH - len(row))
    item = {field: _uncell(str(row[index]), is_json) for index, (field, _, _, is_json) in enumerate(COLUMNS)}
    for field in FIELDS:
        if isinstance(item[field], str) and field not in ("parameter_summary", "error_message", "resources"):
            item[field] = item[field].strip()
    if not item["event_id"]:
        raise SheetFormatError("事件行缺少事件ID")
    if item["category"] not in CATEGORIES:
        raise SheetFormatError(f"事件 {item['event_id']} 的分类无效")
    if item["failed"] not in (_TRUE, _FALSE):
        raise SheetFormatError(f"事件 {item['event_id']} 的失败标记无效")
    identity = item["identity"]
    if not isinstance(identity, dict):
        raise SheetFormatError(f"事件 {item['event_id']} 的身份详情无法解析")
    identity.setdefault("type", item["identity_type"] or "Unknown")
    for key in ("time_utc", "time_local"):
        try:
            stamp = datetime.fromisoformat(item[key].replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                raise ValueError
        except ValueError:
            item[key] = ""  # 表格若改变了时间显示格式，不影响统计
    item.pop("identity_type")
    item.update(identity=identity, account_id=account_id, failed=item["failed"] == _TRUE,
                resources=[line for line in item["resources"].split("\n") if line] or ["—"],
                translation_status=item["translation_status"] or "untranslated")
    return item


def _meta_json(meta):
    text = json.dumps(meta, ensure_ascii=False, separators=(",", ":"), default=str)
    if len(text) > _MAX_META_CHARS:
        meta = dict(meta, region_stats=[], errors=meta.get("errors", [])[:20], warnings=meta.get("warnings", [])[:20])
        text = json.dumps(meta, ensure_ascii=False, separators=(",", ":"), default=str)
    return text


def build_meta(report, *, sheet_title, status, event_rows, run_id=""):
    source = report["metadata"]
    meta = {key: source[key] for key in _META_KEYS if key in source}
    meta["errors"] = [str(item)[:500] for item in meta.get("errors", [])][:100]
    meta["warnings"] = [str(item)[:500] for item in meta.get("warnings", [])][:100]
    meta.update(schema=SCHEMA, sheet_title=sheet_title, status=status, event_rows=event_rows,
                run_id=run_id, written_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    return meta


def meta_row(meta):
    complete = "完整" if meta.get("complete") else "不完整"
    status = {"writing": "写入中", "done": "写入完成"}.get(meta.get("status"), str(meta.get("status")))
    label = (f"{meta.get('account_tag') or ''}-{meta.get('account_id')}".lstrip("-")
             + f" · 报表日 {meta.get('audit_date')} · {status} · 采集{complete} · 事件 {meta.get('event_rows', 0)} 条")
    return [META_MARKER, _meta_json(meta), label]


def encode_report(report, *, sheet_title, run_id=""):
    """返回 (写入中的元数据行, 最终元数据行, 标题+事件行)。"""
    events = report.get("events") or []
    rows = [HEADER] + [event_to_row(event) for event in events]
    options = dict(sheet_title=sheet_title, event_rows=len(events), run_id=run_id)
    return (meta_row(build_meta(report, status="writing", **options)),
            meta_row(build_meta(report, status="done", **options)), rows)


def parse_meta(row):
    """解析第 1 行；不是本程序写入的工作表返回 None。"""
    if not row or str(row[0]).strip() != META_MARKER:
        return None
    try:
        meta = json.loads(row[1])
    except (IndexError, ValueError, TypeError):
        raise SheetFormatError("元数据 JSON 无法解析") from None
    if not isinstance(meta, dict) or meta.get("schema") != SCHEMA:
        raise SheetFormatError("元数据版本与汇总程序不一致，请同时更新 Lambda 与汇总代码")
    if type(meta.get("event_rows")) is not int or meta["event_rows"] < 0:
        raise SheetFormatError("元数据缺少有效的 event_rows")
    if type(meta.get("complete")) is not bool or not isinstance(meta.get("counts"), dict):
        raise SheetFormatError("元数据缺少完整性或分类计数")
    return meta


def decode_events(meta, rows):
    """校验标题和行数后还原事件，并核对计数与 Lambda 写入时一致。"""
    if not rows or [str(cell).strip() for cell in rows[0][:WIDTH]] != HEADER:
        raise SheetFormatError("第 2 行列标题与约定不一致（表格被手工修改或版本不一致）")
    body = list(rows[1:])
    while body and not any(str(cell).strip() for cell in body[-1]):
        body.pop()
    if len(body) != meta["event_rows"]:
        raise SheetFormatError(f"事件行数 {len(body)} 与元数据 {meta['event_rows']} 不一致")
    account = str(meta.get("account_id", ""))
    events = [row_to_event(row, account) for row in body]
    if len({event["event_id"] for event in events}) != len(events):
        raise SheetFormatError("存在重复事件ID")
    counts = Counter(event["category"] for event in events)
    expected = {category: int(meta["counts"].get(category, 0)) for category in CATEGORIES}
    if {category: counts[category] for category in CATEGORIES} != expected:
        raise SheetFormatError("事件分类计数与元数据不一致")
    if "failed_or_partial" in meta and sum(event["failed"] for event in events) != meta["failed_or_partial"]:
        raise SheetFormatError("失败次数与元数据不一致")
    return events
