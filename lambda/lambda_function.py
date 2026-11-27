"""AWS Lambda 入口：采集本账号 CloudTrail 管理事件，写入 Lark 电子表格指定工作表。

一个 Lambda 对应一个 AWS 账号、一个工作表（01、02 ...）。每次运行整表覆盖为
最近一个已结束的北京时间日报窗口（默认 前一天10:00 ≤ 事件时间 < 当天10:00）。
采集、分类、去重和身份识别规则见 cloudtrail_collector.py。

处理程序：lambda_function.lambda_handler
运行时：Python 3.12；凭据：Lambda 执行角色（无需 Access Key）

必填环境变量
  LARK_APP_ID / LARK_APP_SECRET   Lark 自建应用凭证
  LARK_SPREADSHEET_TOKEN          电子表格链接 /sheets/ 后面那一段
  LARK_SHEET_TITLE                工作表名称，例如 01；不存在时自动新建
  ACCOUNT_ID                      本账号 12 位 ID，运行时用 STS 核对，防止写错表
可选环境变量
  ACCOUNT_TAG                     邮件中显示的账号标签，例如 prod-支付
  ACCOUNT_NAME                    账号短名，默认等于 ACCOUNT_ID
  REGIONS                         all（默认，扫描已启用区域 + us-east-1）或逗号分隔区域
  REPORT_START_TIME / REPORT_END_TIME   统计起止时刻 HH:MM，默认 10:00 / 10:00
  REGION_CONCURRENCY              并发查询区域数 1-16，默认 4
  LARK_OPEN_DOMAIN                默认 https://open.larksuite.com（国内飞书用 https://open.feishu.cn）

测试 / 补跑事件（可选）
  {"date": "2026-11-27"}          指定报表结束日期（北京时间）；不填则取最近已结束窗口
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import os
import re
import sys

import cloudtrail_collector
import report_window
from lark_sheets import DEFAULT_DOMAIN, LarkSheetsClient
from sheet_format import META_WIDTH, WIDTH, encode_report

UTC = timezone.utc


def _env(name, default=None, *, required=False):
    value = os.environ.get(name, default if default is not None else "")
    value = value.strip() if isinstance(value, str) else value
    if required and not value:
        raise ValueError(f"缺少环境变量 {name}")
    return value


def load_settings():
    settings = {
        "app_id": _env("LARK_APP_ID", required=True),
        "app_secret": _env("LARK_APP_SECRET", required=True),
        "spreadsheet_token": _env("LARK_SPREADSHEET_TOKEN", required=True),
        "sheet_title": _env("LARK_SHEET_TITLE", required=True),
        "account_id": _env("ACCOUNT_ID", required=True),
        "account_tag": _env("ACCOUNT_TAG"),
        "account_name": _env("ACCOUNT_NAME"),
        "regions": _env("REGIONS", "all") or "all",
        "start_time": _env("REPORT_START_TIME", report_window.DEFAULT_START_TIME),
        "end_time": _env("REPORT_END_TIME", report_window.DEFAULT_END_TIME),
        "domain": _env("LARK_OPEN_DOMAIN", DEFAULT_DOMAIN) or DEFAULT_DOMAIN,
        "region_concurrency": _env("REGION_CONCURRENCY", "4"),
    }
    if not re.fullmatch(r"[0-9]{12}", settings["account_id"]):
        raise ValueError("ACCOUNT_ID 必须为 12 位数字")
    if not re.fullmatch(r"[^\[\]:*?/\\]{1,100}", settings["sheet_title"]):
        raise ValueError("LARK_SHEET_TITLE 不能包含 [ ] : * ? / \\ 且不超过 100 字符")
    if len(settings["account_tag"]) > 120:
        raise ValueError("ACCOUNT_TAG 不超过 120 字符")
    settings["account_name"] = settings["account_name"] or settings["account_id"]
    for key, name in (("start_time", "REPORT_START_TIME"), ("end_time", "REPORT_END_TIME")):
        report_window.parse_clock(settings[key], name)
    if settings["regions"] != "all":
        regions = sorted({item.strip() for item in settings["regions"].split(",") if item.strip()})
        if not regions or any(not re.fullmatch(r"[a-z]{2,}(?:-[a-z0-9]+)+-\d+", item) for item in regions):
            raise ValueError("REGIONS 必须为 all 或逗号分隔的有效区域名")
        settings["regions"] = regions
    try:
        settings["region_concurrency"] = int(settings["region_concurrency"])
    except ValueError:
        raise ValueError("REGION_CONCURRENCY 必须为整数") from None
    if not 1 <= settings["region_concurrency"] <= 16:
        raise ValueError("REGION_CONCURRENCY 范围 1-16")
    return settings


def collect_account(settings, audit_date, start, end, *, session_factory=None):
    """用 Lambda 执行角色核对账号、发现区域，并发查询各区域 CloudTrail。"""
    errors, events, regions, stats = [], [], [], []
    try:
        import boto3
        from botocore.config import Config
        session = (session_factory or boto3.Session)()
        sdk = Config(retries={"mode": "standard", "total_max_attempts": 8}, connect_timeout=10, read_timeout=60)
        seed = session.region_name or os.environ.get("AWS_REGION") or "us-east-1"
        identity = session.client("sts", region_name=seed, config=sdk).get_caller_identity()
        if identity.get("Account") != settings["account_id"]:
            raise ValueError("ConfiguredAccountMismatch")
        if settings["regions"] == "all":
            partition = session.get_partition_for_region(seed)
            found = session.client("ec2", region_name=seed, config=sdk).describe_regions(AllRegions=False)
            regions = sorted({item["RegionName"] for item in found["Regions"]
                              if item.get("OptInStatus") in (None, "opt-in-not-required", "opted-in")})
            if not regions:
                raise ValueError("NoEnabledRegions")
            if partition == "aws":
                regions = sorted(set(regions) | {"us-east-1"})
        else:
            regions = list(settings["regions"])

        def one(region):
            print(f"账号 {settings['account_id']} 查询 {region}", flush=True)
            try:
                client = session.client("cloudtrail", region_name=region, config=sdk)
                rows, failures, region_stat = cloudtrail_collector.collect_region(client, region, start, end)
                note = f"{region}：CloudTrail 查询或解析失败 {len(failures)} 项；请检查权限及网络" if failures else None
                for failure in failures[:5]:
                    print(f"  {failure}", file=sys.stderr, flush=True)
                return rows, region_stat, note
            except Exception as exc:
                return [], None, f"{region}：CloudTrail 查询失败（{type(exc).__name__}）"

        with ThreadPoolExecutor(max_workers=min(settings["region_concurrency"], len(regions))) as pool:
            for rows, region_stat, note in pool.map(one, regions):
                events.extend(rows)
                if region_stat:
                    stats.append(region_stat)
                if note:
                    errors.append(note)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
        errors.append(f"账号身份核验或区域发现失败（{reason}）；请核对 ACCOUNT_ID、执行角色权限及网络")
    report = cloudtrail_collector.build_report(
        events, audit_date=audit_date, start=start, end=end, account_id=settings["account_id"],
        regions=regions, errors=errors, region_stats=stats)
    report["metadata"]["account_name"] = settings["account_name"]
    report["metadata"]["account_tag"] = settings["account_tag"]
    return report


def write_sheet(client, report, sheet_title, *, run_id=""):
    """整表覆盖：标记写入中 → 删除旧数据行 → 增加所需行数 → 按准确范围写入标题和事件 → 回读核对 → 标记写入完成。"""
    writing, done, rows = encode_report(report, sheet_title=sheet_title, run_id=run_id)
    sheet = client.ensure_sheet(sheet_title)
    sheet_id = sheet["sheet_id"]
    # 新建工作表默认只有 14 列，不足 WIDTH 列时在末尾补列；查询不到列数时按全部缺失补足（多出的空列无影响）。
    if sheet["column_count"] < WIDTH:
        client.add_columns(sheet_id, WIDTH - sheet["column_count"] if sheet["column_count"] else WIDTH)
    client.write_rows(sheet_id, 1, [writing], META_WIDTH)
    if sheet["row_count"] > 1:
        client.delete_rows(sheet_id, 2, sheet["row_count"])
    # 删除后只剩第 1 行；再增加 标题+事件+1 行空行（回读核对时确认数据后面没有残留）。
    client.add_rows(sheet_id, len(rows) + 1)
    client.write_rows(sheet_id, 2, rows, WIDTH)
    # 回读第 1 列核对：标题 1 行 + 事件 N 行都在第 2 行开始的位置。
    expected = len(rows)
    check = client.read_rows(sheet_id, 2, 1 + expected + 1, 1)
    written = sum(1 for row in check[:expected] if row[0].strip())
    if written != expected or check[expected][0].strip() or check[0][0] != rows[0][0]:
        raise RuntimeError(f"写入后回读核对失败：期望 {expected} 行，实际 {written} 行；工作表保持“写入中”状态")
    client.write_rows(sheet_id, 1, [done], META_WIDTH)
    return {"sheet_id": sheet_id, "rows": expected - 1}


def lambda_handler(event, context):
    event = event if isinstance(event, dict) else {}
    settings = load_settings()
    now = datetime.now(UTC)
    audit_date, start, end = report_window.report_window(event.get("date"), settings["start_time"],
                                                         settings["end_time"], now)
    if start < now - timedelta(days=90):
        raise ValueError("窗口超出 CloudTrail LookupEvents 90 天范围")
    print(f"开始采集 账号 {settings['account_id']} → 工作表 {settings['sheet_title']}；"
          f"报表日 {audit_date}，窗口 {start.isoformat()} ~ {end.isoformat()}（UTC，结束不含）", flush=True)
    report = collect_account(settings, audit_date, start, end)
    meta = report["metadata"]
    print(json.dumps({"counts": meta["counts"], "total": meta["total"], "complete": meta["complete"],
                      "errors": meta["errors"][:10]}, ensure_ascii=False), flush=True)
    client = LarkSheetsClient(settings["app_id"], settings["app_secret"], settings["spreadsheet_token"],
                              domain=settings["domain"])
    run_id = getattr(context, "aws_request_id", "") if context is not None else ""
    written = write_sheet(client, report, settings["sheet_title"], run_id=run_id)
    print(f"已写入 Lark 工作表 {settings['sheet_title']}：{written['rows']} 条事件", flush=True)
    return {"ok": meta["complete"], "account_id": settings["account_id"], "sheet": settings["sheet_title"],
            "audit_date": audit_date, "events": written["rows"], "complete": meta["complete"],
            "errors": len(meta["errors"])}
