"""Render per-account resource summaries for the email body only.

Only account metadata and the normalized resource-summary helper are consumed.
The PDF renderer, raw events and SMTP delivery are deliberately independent.
"""
from __future__ import annotations

from datetime import datetime
import html
from html import escape
from zoneinfo import ZoneInfo

from resource_summary import RESOURCE_COLUMNS, summarize_resource_operations


_IDENTITY_LABELS = {
    "Role": "角色（Role）",
    "AssumedRole": "角色（AssumedRole）",
    "Root": "Root",
    "AWSService": "AWS 服务（AWSService）",
    "IdentityCenterUser": "身份中心用户（IdentityCenterUser）",
    "FederatedUser": "联合身份用户（FederatedUser）",
    "Unknown": "未知身份（Unknown）",
}
_CELL_STYLE = "border:1px solid #cbd5e1;padding:8px;text-align:right;vertical-align:top;"
_NAME_STYLE = "border:1px solid #cbd5e1;padding:8px;text-align:left;vertical-align:top;word-break:break-word;"
_HEAD_STYLE = "border:1px solid #cbd5e1;padding:8px;background-color:#f1f5f9;text-align:left;vertical-align:top;"
_NO_OPERATIONS = "本账号在上述七类资源中无操作。"


def _line(value):
    """Keep labels on one line without truncating any identity or account tag."""
    if not isinstance(value, str):
        return ""
    return "".join(character if ord(character) >= 32 and ord(character) != 127 else " "
                   for character in value).strip()


def _sections(reports):
    reports = [reports] if isinstance(reports, dict) else reports
    if not isinstance(reports, list) or not reports:
        raise ValueError("邮件资源汇总需要至少一份账号报告。")
    for report in reports:
        if not isinstance(report, dict) or not isinstance(report.get("metadata"), dict):
            raise ValueError("邮件资源汇总需要有效的账号 metadata。")
        meta = report["metadata"]
        account = _line(meta.get("account_id")) or "未知账号"
        tag = _line(meta.get("account_tag"))
        heading = account + "-" + tag if tag else account
        status = ("查询状态：所列查询完成。" if meta.get("complete") is True else
                  "查询状态：不完整；部分查询或解析失败，请检查任务日志。")
        yield heading, status, summarize_resource_operations(report)


def _identity(row):
    actor = _line(row.get("actor")) or "未知身份"
    kind = _line(row.get("identity_type")) or "Unknown"
    if kind == "IAMUser":
        return actor
    label = _IDENTITY_LABELS.get(kind, "身份（" + kind + "）")
    return label + "：" + actor


def _counts(row):
    """Read only the seven fixed aggregate counts from the helper result."""
    values = row["counts"]
    return [str(values[column]) for column in RESOURCE_COLUMNS]


def _resource_rows(summary):
    """Select matching identities for mail without changing the full summary."""
    return [row for row in summary["rows"] if any(row["counts"][column] > 0 for column in RESOURCE_COLUMNS)]


def _text_cell(value):
    # Escaped pipes keep a label from masquerading as additional table columns.
    return value.replace("\\", "\\\\").replace("|", "\\|")


def render_resource_tables_text(reports):
    """Return all accounts and matching identities as pipe-separated tables."""
    sections = []
    for heading, status, summary in _sections(reports):
        lines = [heading, status]
        rows = _resource_rows(summary) if summary["available"] else []
        if not summary["available"]:
            lines.append("资源操作统计不可用；请使用新版程序重新生成报告。")
        elif not rows:
            lines.append(_NO_OPERATIONS)
        else:
            lines.append(" | ".join(["具体用户", *RESOURCE_COLUMNS]))
            lines.append(" | ".join(["---"] * (len(RESOURCE_COLUMNS) + 1)))
            for row in rows:
                lines.append(" | ".join([_text_cell(_identity(row)), *_counts(row)]))
        sections.append("\n".join(lines))
    return "\n\n".join(sections)


def render_resource_tables_html(reports):
    """Return escaped email HTML fragments with inline-styled real tables."""
    sections = []
    for heading, status, summary in _sections(reports):
        parts = ['<div style="margin:24px 0;">',
                 '<h3 style="margin:0 0 8px;font-size:16px;">' + escape(heading) + '</h3>',
                 '<p style="margin:0 0 12px;">' + escape(status) + '</p>']
        rows = _resource_rows(summary) if summary["available"] else []
        if not summary["available"]:
            parts.append('<p style="margin:0;">资源操作统计不可用；请使用新版程序重新生成报告。</p>')
        elif not rows:
            parts.append('<p style="margin:0;">' + _NO_OPERATIONS + '</p>')
        else:
            parts.append('<table style="border-collapse:collapse;width:100%;font-size:13px;">')
            parts.append('<thead><tr>')
            for column in ["具体用户", *RESOURCE_COLUMNS]:
                parts.append('<th scope="col" style="' + _HEAD_STYLE + '">' + escape(column) + '</th>')
            parts.append('</tr></thead><tbody>')
            for row in rows:
                parts.append('<tr><td style="' + _NAME_STYLE + '">' + escape(_identity(row)) + '</td>')
                for value in _counts(row):
                    parts.append('<td style="' + _CELL_STYLE + '">' + escape(value) + '</td>')
                parts.append('</tr>')
            parts.append('</tbody></table>')
        parts.append('</div>')
        sections.append("".join(parts))
    return "\n".join(sections)


def _mail_window(meta):
    stamps = []
    for key in ("window_start_local", "window_end_local_exclusive"):
        value = meta.get(key)
        try:
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except (AttributeError, ValueError, TypeError):
            raise ValueError("邮件报告必须提供有效的统计起止时间。") from None
        if stamp.tzinfo is None or stamp.utcoffset() is None:
            raise ValueError("邮件报告统计时间必须包含时区。")
        stamps.append(stamp.astimezone(ZoneInfo("Asia/Shanghai")))
    if stamps[0] >= stamps[1]:
        raise ValueError("邮件报告统计结束时间必须晚于开始时间。")
    return tuple(stamps)


def _message_intro(reports):
    """Render one shared introduction from the metadata display whitelist."""
    reports = [reports] if isinstance(reports, dict) else reports
    if not isinstance(reports, list) or not reports:
        raise ValueError("邮件正文需要至少一份账号报告。")
    metadata = [report["metadata"] for report in reports]
    window = _mail_window(metadata[0])
    if any(_mail_window(meta) != window for meta in metadata[1:]):
        raise ValueError("同一封邮件中的账号必须使用相同统计窗口。")
    complete = all(meta.get("complete") is True for meta in metadata)
    start, end = (stamp.strftime("%Y-%m-%d %H:%M:%S") for stamp in window)
    lines = ["各位领导和同事好：", "AWS 账号操作审计日报",
             "查询范围（北京时间，结束时刻不含）：", f"{start} 至 {end}",
             "查询状态：所列查询完成。" if complete else
             "查询状态：不完整；部分账号查询或解析失败，请检查任务日志。",
             "PDF 附件按 IAM 用户 / 角色汇总增删改查及中文事件的调用次数和失败次数。",
             f"账号总数：{len(metadata)}", "账号信息："]
    for meta in metadata:
        account = _line(str(meta["account_id"]))
        tag = _line(str(meta.get("account_tag", "")))[:120].strip()
        lines.append(tag + "-" + account if tag else account)
    if any(meta.get("offline") for meta in metadata):
        lines.append("离线输入报告；未向 AWS 验证数据完整性。")
    return "\n".join(lines)


def message_body(reports, report_url=""):
    """Plain-text introduction and per-account user/resource tables.

    The legacy URL argument is ignored. Only metadata and precomputed counts
    are displayed; event request bodies and responses are never read.
    """
    return (_message_intro(reports) + "\n\n按用户统计资源操作数量（API 调用次数，含失败请求）\n\n"
            + render_resource_tables_text(reports))


def message_body_html(reports):
    """HTML email body with the same introduction and escaped count tables."""
    intro = html.escape(_message_intro(reports)).replace("\n", "<br>\n")
    return ('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1"></head>'
            '<body style="margin:0;padding:24px;color:#18304d;background:#fff;'
            'font-family:Arial,Microsoft YaHei,sans-serif;line-height:1.6">'
            '<div>' + intro + '</div>'
            '<h2 style="margin:24px 0 8px;font-size:18px">按用户统计资源操作数量</h2>'
            '<p style="margin:0 0 16px">按 API 调用次数计，包含失败请求。</p>'
            + render_resource_tables_html(reports) + '</body></html>')

