#!/usr/bin/env python3
"""汇总端：读取 Lark 电子表格中各账号工作表 → 每账号生成一份 PDF → 由本服务器合并发送一封邮件。

本程序不访问 AWS、不需要 AWS 凭据。工作表由各账号的 Lambda 每天写入（见 ../lambda）。

  python summary.py --config config.json --check-config            只校验配置
  python summary.py --config config.json --check-lark              只读查看各工作表状态
  python summary.py --config config.json --date 2026-11-27         生成 PDF，不发邮件
  python summary.py --config config.json --date 2026-11-27 --send-mail
返回码：0 完成；1 配置/启动失败；2 有账号数据不完整；3 邮件失败或投递不确定；5 PDF 生成失败
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import tempfile

from identity_summary import summarize_identities, summarize_identity_events
from lark_sheets import LarkApiError, LarkSheetsClient
from report_window import BEIJING, report_window
from settings import load_settings
from sheet_format import CATEGORIES, META_WIDTH, WIDTH, SheetFormatError, decode_events, parse_meta

UTC = timezone.utc
DEFAULT_CONFIG = "/usr/local/aws-user-audit-lark/config.json"
_SHEET_ONLY_KEYS = {"schema", "status", "event_rows", "run_id", "written_at"}


def make_client(config):
    return LarkSheetsClient(config["LARK_APP_ID"], config["LARK_APP_SECRET"], config["LARK_SPREADSHEET_TOKEN"],
                            domain=config["LARK_OPEN_DOMAIN"])


def incomplete_report(title, message, audit_date, start, end, meta=None):
    """工作表不可用时生成“不完整、无事件”的账号报告，绝不当成 0 次操作。"""
    meta = meta or {}
    account = str(meta.get("account_id") or "")
    if not re.fullmatch(r"[0-9]{12}", account):
        account = "sheet-" + re.sub(r"[^A-Za-z0-9_-]", "_", title)
    hours = (end - start).total_seconds() / 3600
    metadata = {
        "audit_date": audit_date, "timezone": "Asia/Shanghai", "account_id": account,
        "account_name": str(meta.get("account_name") or account),
        "account_tag": str(meta.get("account_tag") or f"工作表{title}"), "sheet_title": title,
        "window_mode": "configured_daily", "window_hours": hours,
        "period_label": f"北京时间前一天{start.astimezone(BEIJING):%H:%M}至报表日{end.astimezone(BEIJING):%H:%M}（{hours:g}小时）",
        "window_start_local": start.astimezone(BEIJING).isoformat(sep=" ", timespec="seconds"),
        "window_end_local_exclusive": end.astimezone(BEIJING).isoformat(sep=" ", timespec="seconds"),
        "window_start_utc": start.isoformat(), "window_end_utc_exclusive": end.isoformat(),
        "generated_at": datetime.now(UTC).astimezone(BEIJING).isoformat(timespec="seconds"),
        "data_mode": "Lark 电子表格中转", "complete": False, "regions": list(meta.get("regions") or []),
        "errors": [f"工作表 {title}：{message}"], "warnings": [], "total": 0, "failed_or_partial": 0,
        "counts": {category: 0 for category in CATEGORIES},
    }
    return {"metadata": metadata, "actors": [], "actor_events": [], "events": []}


def report_from_sheet(meta, events, title):
    metadata = {key: value for key, value in meta.items() if key not in _SHEET_ONLY_KEYS}
    metadata["sheet_title"] = title
    metadata["data_mode"] = "AWS CloudTrail LookupEvents（Lambda 采集，经 Lark 电子表格中转）"
    return {"metadata": metadata, "actors": summarize_identities(events),
            "actor_events": summarize_identity_events(events), "events": events}


def inspect_sheet(client, sheet):
    """只读第 1 行元数据；返回 (meta, 问题说明)。"""
    row = client.read_rows(sheet["sheet_id"], 1, 1, META_WIDTH)[0]
    try:
        meta = parse_meta(row)
    except SheetFormatError as exc:
        return None, str(exc)
    if meta is None:
        return None, "没有审计数据（对应 Lambda 可能尚未运行）"
    if meta.get("status") != "done":
        return meta, "Lambda 写入未完成（状态：写入中），可能超时或写入中断"
    return meta, None


def load_reports(config, client, audit_date, start, end):
    """按 LARK_SHEETS 顺序返回账号报告；每个工作表恰好对应一份报告。"""
    sheets = {sheet["title"]: sheet for sheet in client.list_sheets()}
    reports, accounts = [], {}
    for title in config["LARK_SHEETS"]:
        sheet = sheets.get(title)
        if sheet is None:
            reports.append(incomplete_report(title, "工作表不存在", audit_date, start, end))
            continue
        meta, problem = inspect_sheet(client, sheet)
        if problem:
            reports.append(incomplete_report(title, problem, audit_date, start, end, meta))
            continue
        if (meta.get("audit_date") != audit_date or meta.get("window_start_utc") != start.isoformat()
                or meta.get("window_end_utc_exclusive") != end.isoformat()):
            reports.append(incomplete_report(
                title, f"表内为报表日 {meta.get('audit_date')}（{meta.get('window_start_local')} 至 "
                       f"{meta.get('window_end_local_exclusive')}）的数据，没有报表日 {audit_date} 的数据；"
                       "请检查 Lambda 是否按时运行，以及两端 REPORT_START_TIME / REPORT_END_TIME 是否一致",
                audit_date, start, end, meta))
            continue
        account = str(meta.get("account_id", ""))
        if not re.fullmatch(r"[0-9]{12}", account):
            reports.append(incomplete_report(title, "元数据中的账号 ID 无效", audit_date, start, end))
            continue
        if account in accounts:
            reports.append(incomplete_report(title, f"账号 {account} 与工作表 {accounts[account]} 重复；"
                                                    "请检查 Lambda 的 LARK_SHEET_TITLE", audit_date, start, end))
            continue
        try:
            rows = client.read_rows(sheet["sheet_id"], 2, meta["event_rows"] + 3, WIDTH)
            report = report_from_sheet(meta, decode_events(meta, rows), title)
        except (SheetFormatError, ValueError) as exc:
            reports.append(incomplete_report(title, f"数据校验失败：{exc}", audit_date, start, end, meta))
            continue
        accounts[account] = title
        state = "完整" if report["metadata"]["complete"] else "不完整（Lambda 采集有错误）"
        print(f"工作表 {title}：账号 {account}，{len(report['events'])} 条事件，{state}", flush=True)
        reports.append(report)
    return reports


def archive_report(report, output_dir):
    """私有归档：OUTPUT_DIRECTORY/<账号>/<报表日>/report.json（权限 0600）。"""
    meta = report["metadata"]
    folder = Path(output_dir) / re.sub(r"[^A-Za-z0-9_-]", "_", str(meta["account_id"])) / meta["audit_date"]
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary = tempfile.mkstemp(prefix=".report-", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2, default=str)
        os.replace(temporary, folder / "report.json")
    finally:
        Path(temporary).unlink(missing_ok=True)
    return folder


def run(config, day=None, *, send_mail=False, automatic_mail=False, force_resend=False, now=None, client=None):
    from mail_delivery import _locked, deliver_reports
    from pdf_report import render_report_pdf

    supplied_clock = now
    now = now or datetime.now(UTC)
    audit_date, start, end = report_window(day, config["REPORT_START_TIME"], config["REPORT_END_TIME"], now)
    print(f"汇总报表日 {audit_date}：北京时间 {start.astimezone(BEIJING):%Y-%m-%d %H:%M:%S} 至 "
          f"{end.astimezone(BEIJING):%Y-%m-%d %H:%M:%S}（结束时刻不含）", flush=True)
    state = Path(config["STATE_DIRECTORY"])
    if state.is_symlink():
        raise ValueError("状态目录不能为符号链接")
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix" and state.stat().st_mode & 0o077:
        raise ValueError("状态目录须仅运行用户可访问，请执行 chmod 700")
    issues = set()
    with _locked(state / "job"):
        Path(config["OUTPUT_DIRECTORY"]).mkdir(parents=True, exist_ok=True, mode=0o700)
        reports = load_reports(config, client or make_client(config), audit_date, start, end)
        pdfs = []
        for report in reports:
            meta = report["metadata"]
            account = meta["account_id"]
            if not meta["complete"]:
                issues.add("collection")
                for error in meta.get("errors", [])[:5]:
                    print(f"  账号 {account} 不完整：{error}", file=sys.stderr)
            try:
                folder = archive_report(report, config["OUTPUT_DIRECTORY"])
                pdf = folder / f"{account}-{audit_date}-aws操作审计.pdf"
                render_report_pdf(report, pdf, config.get("PDF_FONT_PATH") or None)
                pdfs.append(pdf)
                print(f"账号 {account} PDF 已生成：{pdf}", flush=True)
            except Exception as exc:
                issues.add("pdf")
                print(f"账号 {account} PDF 生成失败（{type(exc).__name__}: {exc}）；其他账号继续。", file=sys.stderr)
        if send_mail:
            if len(pdfs) != len(reports):
                issues.add("mail")
                print("邮件未发送：部分账号 PDF 生成失败，已保留其他报告。", file=sys.stderr)
            else:
                result = deliver_reports(reports, pdfs, config, config["STATE_DIRECTORY"], automatic=automatic_mail,
                                         force_resend=force_resend, now=supplied_clock or datetime.now(UTC))
                if result["status"] in {"failed", "uncertain"}:
                    issues.add("mail")
                print({"accepted": "邮件服务器已接受，所有账号 PDF 已合并为一封邮件发送。",
                       "suppressed": "邮件未重复发送：该报表已发送过，或已用完当日自动邮件额度。",
                       "disabled": "自动邮件已关闭（AUTO_MAIL_MAX_PER_DAY=0）；PDF 已生成。",
                       "failed": "邮件发送失败；PDF 已保留，请检查 SMTP 配置和网络。",
                       "uncertain": "邮件投递结果未确认；PDF 已保留，请核实收件箱后再用 --force-resend 手动重发。"}
                      .get(result["status"], "邮件状态未确认。"), flush=True)
    if "collection" in issues:
        return 2
    if "pdf" in issues:
        return 5
    if "mail" in issues:
        return 3
    return 0


def check_lark(config, day=None, *, now=None, client=None):
    """只读：列出 LARK_SHEETS 各工作表状态，不生成文件、不发邮件。"""
    audit_date, start, end = report_window(day, config["REPORT_START_TIME"], config["REPORT_END_TIME"], now)
    client = client or make_client(config)
    sheets = {sheet["title"]: sheet for sheet in client.list_sheets()}
    print(f"目标报表日 {audit_date}（北京时间 {start.astimezone(BEIJING):%m-%d %H:%M} 至 {end.astimezone(BEIJING):%m-%d %H:%M}）")
    ready = True
    for title in config["LARK_SHEETS"]:
        if title not in sheets:
            print(f"  [{title}] 工作表不存在")
            ready = False
            continue
        meta, problem = inspect_sheet(client, sheets[title])
        if meta is None:
            print(f"  [{title}] {problem}")
            ready = False
            continue
        same = meta.get("audit_date") == audit_date
        ready = ready and same and not problem and meta.get("complete") is True
        print(f"  [{title}] {meta.get('account_tag') or ''}-{meta.get('account_id')} 报表日 {meta.get('audit_date')}"
              f"{'' if same else '（不是目标日）'} 事件 {meta.get('event_rows')} 条 "
              f"采集{'完整' if meta.get('complete') else '不完整'}" + (f" ⚠ {problem}" if problem else ""))
    return 0 if ready else 2


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    parser.add_argument("--date", help="北京时间报表结束日期 YYYY-MM-DD；默认最近一个已结束的统计窗口")
    parser.add_argument("--send-mail", action="store_true", help="所有账号 PDF 合并为一封邮件发送")
    parser.add_argument("--automatic-mail", action="store_true", help="定时任务使用：每个北京时间自然日最多自动发送一封")
    parser.add_argument("--force-resend", action="store_true", help="核实历史投递后手动重发同一报表")
    parser.add_argument("--check-config", action="store_true", help="只校验本地配置，不访问 Lark/SMTP")
    parser.add_argument("--check-lark", action="store_true", help="只读查看各工作表状态，不生成文件、不发邮件")
    args = parser.parse_args(argv)
    try:
        if (args.automatic_mail and not args.send_mail) or (args.force_resend and (not args.send_mail or args.automatic_mail)):
            raise ValueError("--automatic-mail 必须配合 --send-mail；--force-resend 仅用于手动发送")
        config = load_settings(args.config)
        if (args.send_mail and (not args.automatic_mail or config["AUTO_MAIL_MAX_PER_DAY"])) or \
                (args.check_config and config["AUTO_MAIL_MAX_PER_DAY"]):
            config = load_settings(args.config, require_mail=True)
        if args.check_config:
            print("配置检查通过；未访问 Lark、未发送邮件。")
            return 0
        if args.check_lark:
            return check_lark(config, args.date)
        return run(config, args.date, send_mail=args.send_mail, automatic_mail=args.automatic_mail,
                   force_resend=args.force_resend)
    except (ValueError, LarkApiError) as exc:
        print(f"汇总任务失败：{exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"汇总任务失败：{type(exc).__name__}；已生成的报告会保留。", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
