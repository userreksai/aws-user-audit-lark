"""Lambda 写表 → Lark 中转 → 汇总读取 的离线联动测试（不访问 AWS、Lark、SMTP）。"""
from __future__ import annotations

import copy
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "lambda"), str(ROOT / "summary")]

import cloudtrail_collector  # noqa: E402
import lambda_function as lambda_collector  # noqa: E402
import settings  # noqa: E402
import sheet_format as codec  # noqa: E402
import summary  # noqa: E402
from identity_summary import summarize_identities, summarize_identity_events  # noqa: E402
from lark_sheets import LarkApiError, LarkSheetsClient, cell_text, column_letter  # noqa: E402
NOW = datetime(2026, 11, 27, 3, 30, tzinfo=timezone.utc)  # 北京时间 2026-11-27 11:30
START = datetime(2026, 11, 26, 2, 0, tzinfo=timezone.utc)  # 北京时间 11-26 10:00
END = datetime(2026, 11, 27, 2, 0, tzinfo=timezone.utc)    # 北京时间 11-27 10:00


def events(account="123456789012"):
    """覆盖 IAM 用户、角色会话、Identity Center、失败请求、Secrets 查看、登录与普通读取。"""
    base = [
        {"eventID": "e1", "eventTime": "2026-11-26T03:00:00Z", "eventSource": "ec2.amazonaws.com",
         "eventName": "AuthorizeSecurityGroupIngress", "awsRegion": "eu-north-1", "readOnly": False,
         "recipientAccountId": account, "sourceIPAddress": "203.0.113.1",
         "userIdentity": {"type": "IAMUser", "userName": "beiou", "arn": f"arn:aws:iam::{account}:user/beiou",
                          "principalId": "AIDA1"},
         "requestParameters": {"groupId": "sg-1"}, "responseElements": {"_return": True}},
        {"eventID": "e2", "eventTime": "2026-11-26T04:00:00Z", "eventSource": "ec2.amazonaws.com",
         "eventName": "RunInstances", "awsRegion": "eu-north-1", "readOnly": False,
         "recipientAccountId": account, "errorCode": "UnauthorizedOperation",
         "userIdentity": {"type": "IAMUser", "userName": "beiou", "arn": f"arn:aws:iam::{account}:user/beiou",
                          "principalId": "AIDA1"}},
        {"eventID": "e3", "eventTime": "2026-11-26T05:00:00Z", "eventSource": "rds.amazonaws.com",
         "eventName": "ModifyDBInstance", "awsRegion": "us-east-1", "readOnly": False,
         "recipientAccountId": account,
         "userIdentity": {"type": "AssumedRole", "arn": f"arn:aws:sts::{account}:assumed-role/Ops/alice",
                          "principalId": "AROA1:alice",
                          "sessionContext": {"sessionIssuer": {"userName": "Ops", "arn": f"arn:aws:iam::{account}:role/Ops"}}},
         "requestParameters": {"dBInstanceIdentifier": "=db-1"}},
        {"eventID": "e4", "eventTime": "2026-11-26T06:00:00Z", "eventSource": "secretsmanager.amazonaws.com",
         "eventName": "GetSecretValue", "awsRegion": "eu-north-1", "readOnly": True,
         "recipientAccountId": account,
         "userIdentity": {"type": "AssumedRole", "arn": f"arn:aws:sts::{account}:assumed-role/Ops/bob",
                          "principalId": "AROA1:bob",
                          "sessionContext": {"sessionIssuer": {"userName": "Ops", "arn": f"arn:aws:iam::{account}:role/Ops"}}}},
        {"eventID": "e5", "eventTime": "2026-11-26T07:00:00Z", "eventSource": "signin.amazonaws.com",
         "eventName": "ConsoleLogin", "eventType": "AwsConsoleSignIn", "awsRegion": "us-east-1",
         "recipientAccountId": account, "responseElements": {"ConsoleLogin": "Success"},
         "additionalEventData": {"MFAUsed": "Yes"},
         "userIdentity": {"type": "IdentityCenterUser", "principalId": "p1",
                          "onBehalfOf": {"userId": "u-1", "identityStoreArn": "arn:aws:identitystore::1:identitystore/d-1"}}},
        {"eventID": "e6", "eventTime": "2026-11-26T08:00:00Z", "eventSource": "ec2.amazonaws.com",
         "eventName": "DescribeInstances", "awsRegion": "eu-north-1", "readOnly": True,
         "recipientAccountId": account, "userIdentity": {"type": "IAMUser", "userName": "beiou"}},
    ]
    return base


def direct_report(account="123456789012", errors=None):
    report = cloudtrail_collector.build_report(
        events(account), audit_date="2026-11-27", start=START, end=END,
        account_id=account, regions=["eu-north-1", "us-east-1"], errors=errors or [])
    report["metadata"]["account_name"] = account
    report["metadata"]["account_tag"] = "prod-支付"
    return report


class FakeLark:
    """内存版电子表格，行为与 LarkSheetsClient 的方法一致。"""

    def __init__(self, columns=20):
        self.sheets = {}
        self.columns = columns
        self.calls = []

    def _sheet(self, sheet_id):
        return next(sheet for sheet in self.sheets.values() if sheet["sheet_id"] == sheet_id)

    def list_sheets(self):
        return [{"sheet_id": s["sheet_id"], "title": t, "index": s["index"], "row_count": len(s["rows"]),
                 "column_count": s["columns"]} for t, s in sorted(self.sheets.items(), key=lambda p: p[1]["index"])]

    def find_sheet(self, title):
        return next((s for s in self.list_sheets() if s["title"] == title), None)

    def ensure_sheet(self, title):
        if title not in self.sheets:
            self.sheets[title] = {"sheet_id": "sid" + title, "index": len(self.sheets),
                                  "rows": [[""] * self.columns for _ in range(200)], "columns": self.columns}
        return self.find_sheet(title)

    def add_columns(self, sheet_id, count):
        sheet = self._sheet(sheet_id)
        sheet["columns"] += count
        for row in sheet["rows"]:
            row.extend([""] * count)

    def _check_width(self, sheet, width):
        if width > sheet["columns"]:
            raise LarkApiError("写入", 90202, "range out of sheet")

    def write_rows(self, sheet_id, first_row, rows, width):
        sheet = self._sheet(sheet_id)
        self._check_width(sheet, width)
        if first_row + len(rows) - 1 > len(sheet["rows"]):
            # 与真实接口一致：写入范围不能超出工作表现有行数。
            raise LarkApiError("写入单元格", 90202, "range in request is wrong")
        self.calls.append(("write", first_row, len(rows)))
        for offset, values in enumerate(rows):
            target = sheet["rows"][first_row + offset - 1]
            for column, value in enumerate(values):
                target[column] = value

    def add_rows(self, sheet_id, count):
        sheet = self._sheet(sheet_id)
        sheet["rows"].extend([""] * sheet["columns"] for _ in range(count))

    def delete_rows(self, sheet_id, first_row, last_row):
        sheet = self._sheet(sheet_id)
        del sheet["rows"][first_row - 1:last_row]
        if not sheet["rows"]:
            raise AssertionError("工作表必须保留至少一行")

    def read_rows(self, sheet_id, first_row, last_row, width):
        sheet = self._sheet(sheet_id)
        out = []
        for number in range(first_row, last_row + 1):
            row = sheet["rows"][number - 1] if number <= len(sheet["rows"]) else []
            out.append((list(row[:width]) + [""] * width)[:width])
        return out


def config_for(directory, **overrides):
    path = Path(directory) / "config.json"
    data = json.loads(summary_strip(ROOT / "summary" / "config.example.json"))
    data.update({"LARK_APP_ID": "cli_x", "LARK_APP_SECRET": "secret", "LARK_SPREADSHEET_TOKEN": "ICCKsRdaJhCzMItd25plkoBMgNe",
                 "OUTPUT_DIRECTORY": str(Path(directory) / "reports"), "STATE_DIRECTORY": str(Path(directory) / ".state"),
                 "LARK_SHEETS": ["01", "02"], "AUTO_MAIL_MAX_PER_DAY": 0})
    data.update(overrides)
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return settings.load_settings(path)


def summary_strip(path):
    from settings_jsonc import strip_json_comments
    return strip_json_comments(path.read_text(encoding="utf-8"))


def quiet(function, *args, **kwargs):
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        return function(*args, **kwargs)


class CodecTests(unittest.TestCase):
    def test_round_trip_keeps_every_event_field(self):
        report = direct_report()
        writing, done, rows = codec.encode_report(report, sheet_title="01")
        meta = codec.parse_meta(done)
        decoded = codec.decode_events(meta, rows + [[""] * codec.WIDTH])
        expected = [{key: value for key, value in event.items() if key != "details_note"} for event in report["events"]]
        self.assertEqual(decoded, expected)
        self.assertTrue(any(event["parameters"] for event in decoded))
        self.assertTrue(any(event["login_details"] for event in decoded))
        rebuilt = summary.report_from_sheet(meta, decoded, "01")
        self.assertEqual(rebuilt["actors"], summarize_identities(report["events"]))
        self.assertEqual(rebuilt["actor_events"], summarize_identity_events(report["events"]))
        self.assertEqual(rebuilt["metadata"]["counts"], report["metadata"]["counts"])
        self.assertEqual(codec.parse_meta(writing)["status"], "writing")

    def test_large_json_cells_are_truncated_not_dropped(self):
        report = direct_report()
        report["events"][0]["parameters"] = {"policyDocument": "x" * 100_000}
        _, done, rows = codec.encode_report(report, sheet_title="01")
        cell = rows[1][codec.FIELDS.index("parameters")]
        self.assertLessEqual(len(cell), codec.JSON_LIMIT)
        self.assertTrue(cell.endswith(codec.TRUNCATED))
        decoded = codec.decode_events(codec.parse_meta(done), rows)
        self.assertIsInstance(decoded[0]["parameters"], str)

    def test_shared_modules_are_identical_in_both_deployments(self):
        for name in ("sheet_format.py", "lark_sheets.py", "report_window.py"):
            self.assertEqual((ROOT / "lambda" / name).read_bytes(), (ROOT / "summary" / name).read_bytes(), name)

    def test_formula_like_text_is_escaped_and_restored(self):
        report = direct_report()
        _, _, rows = codec.encode_report(report, sheet_title="01")
        self.assertFalse(any(str(cell).startswith("=") for row in rows for cell in row))
        meta = codec.parse_meta(codec.encode_report(report, sheet_title="01")[1])
        restored = codec.decode_events(meta, rows)
        self.assertEqual(restored[[e["event_id"] for e in restored].index("e3")]["parameters"],
                         {"dBInstanceIdentifier": "=db-1"})

    def test_tampered_sheet_is_rejected(self):
        report = direct_report()
        _, done, rows = codec.encode_report(report, sheet_title="01")
        meta = codec.parse_meta(done)
        with self.assertRaises(codec.SheetFormatError):
            codec.decode_events(meta, rows[:-1])  # 少一行
        changed = copy.deepcopy(rows)
        changed[1][codec.FIELDS.index("category")] = "删除"
        with self.assertRaises(codec.SheetFormatError):
            codec.decode_events(meta, changed)  # 分类被改
        header = copy.deepcopy(rows)
        header[0][0] = "ID"
        with self.assertRaises(codec.SheetFormatError):
            codec.decode_events(meta, header)

    def test_foreign_or_wrong_version_meta(self):
        self.assertIsNone(codec.parse_meta(["测试1", "100", ""]))
        self.assertIsNone(codec.parse_meta([]))
        with self.assertRaises(codec.SheetFormatError):
            codec.parse_meta([codec.META_MARKER, json.dumps({"schema": "old"}), ""])

    def test_lark_rich_text_cells(self):
        self.assertEqual(cell_text([{"type": "url", "text": "https://docs.aws.amazon.com/x", "link": "x"}]),
                         "https://docs.aws.amazon.com/x")
        self.assertEqual(cell_text(12.0), "12")
        self.assertEqual(column_letter(25), "Y")
        self.assertEqual(column_letter(27), "AA")


class LambdaWriteTests(unittest.TestCase):
    def test_write_sheet_overwrites_previous_day_and_adds_columns(self):
        lark = FakeLark(columns=14)  # Lark 新建工作表默认 14 列 × 200 行
        lambda_collector.write_sheet(lark, direct_report(), "01")
        bigger = direct_report()
        bigger["events"] = bigger["events"] * 1  # 同样数据再次写入，模拟次日覆盖
        lambda_collector.write_sheet(lark, bigger, "01")
        rows = lark.sheets["01"]["rows"]
        meta = codec.parse_meta(rows[0][:3])
        self.assertEqual(meta["status"], "done")
        self.assertEqual(rows[1][:codec.WIDTH], codec.HEADER)
        self.assertEqual(sum(1 for row in rows if any(row)), 2 + meta["event_rows"])
        self.assertGreaterEqual(lark.sheets["01"]["columns"], codec.WIDTH)

    def test_write_more_rows_than_default_grid_then_shrink(self):
        lark = FakeLark(columns=14)
        big = direct_report()
        template = big["events"][0]
        big["events"] = [dict(template, event_id=f"x{i}") for i in range(934)]
        big["metadata"]["counts"] = {c: (934 if c == template["category"] else 0) for c in codec.CATEGORIES}
        big["metadata"]["failed_or_partial"] = 0 if not template["failed"] else 934
        lambda_collector.write_sheet(lark, big, "01")
        rows = lark.sheets["01"]["rows"]
        self.assertEqual(sum(1 for row in rows if any(row)), 2 + 934)
        lambda_collector.write_sheet(lark, direct_report(), "01")
        rows = lark.sheets["01"]["rows"]
        self.assertEqual(sum(1 for row in rows if any(row)), 2 + len(direct_report()["events"]))
        meta = codec.parse_meta(rows[0][:3])
        self.assertEqual(codec.decode_events(meta, [r[:codec.WIDTH] for r in rows[1:]])[0]["event_id"], "e1")

    def test_settings_validation(self):
        env = {"LARK_APP_ID": "a", "LARK_APP_SECRET": "b", "LARK_SPREADSHEET_TOKEN": "ICCKsRdaJhCzMItd25plkoBMgNe",
               "LARK_SHEET_TITLE": "01", "ACCOUNT_ID": "123456789012", "REGIONS": "us-east-1, eu-north-1"}
        with mock.patch.dict(os.environ, env, clear=True):
            settings = lambda_collector.load_settings()
            self.assertEqual(settings["regions"], ["eu-north-1", "us-east-1"])
            self.assertEqual(settings["account_name"], "123456789012")
        for key, value in (("ACCOUNT_ID", "12345"), ("LARK_SHEET_TITLE", "a/b"), ("REPORT_END_TIME", "25:00"),
                           ("REGION_CONCURRENCY", "99")):
            with mock.patch.dict(os.environ, dict(env, **{key: value}), clear=True):
                with self.assertRaises(ValueError):
                    lambda_collector.load_settings()
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                lambda_collector.load_settings()

    def test_handler_defaults_to_latest_finished_window_and_writes_sheet(self):
        env = {"LARK_APP_ID": "a", "LARK_APP_SECRET": "b", "LARK_SPREADSHEET_TOKEN": "ICCKsRdaJhCzMItd25plkoBMgNe",
               "LARK_SHEET_TITLE": "02", "ACCOUNT_ID": "123456789012", "ACCOUNT_TAG": "prod-支付"}
        lark = FakeLark()
        seen = {}

        def fake_collect(settings, audit_date, start, end):
            seen.update(audit_date=audit_date, start=start, end=end)
            return direct_report()

        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return NOW
        context = mock.Mock(aws_request_id="req-1")
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(lambda_collector, "collect_account", fake_collect), \
                mock.patch.object(lambda_collector, "LarkSheetsClient", lambda *a, **k: lark), \
                mock.patch.object(lambda_collector, "datetime", Clock):
            result = quiet(lambda_collector.lambda_handler, {}, context)
        self.assertEqual((seen["audit_date"], seen["start"], seen["end"]), ("2026-11-27", START, END))
        self.assertEqual(result["sheet"], "02")
        self.assertEqual(result["events"], len(direct_report()["events"]))
        meta = codec.parse_meta(lark.sheets["02"]["rows"][0][:3])
        self.assertEqual((meta["run_id"], meta["status"], meta["account_tag"]), ("req-1", "done", "prod-支付"))

    def test_collect_account_uses_role_and_rejects_wrong_account(self):
        session = mock.Mock(region_name="eu-north-1")
        sts, ec2, trail = mock.Mock(), mock.Mock(), mock.Mock()
        sts.get_caller_identity.return_value = {"Account": "999999999999"}
        session.client.side_effect = lambda name, **_: {"sts": sts, "ec2": ec2, "cloudtrail": trail}[name]
        settings = {"account_id": "123456789012", "account_name": "n", "account_tag": "t", "regions": "all",
                    "region_concurrency": 2}
        fake_boto = mock.Mock()
        fake_botocore = mock.Mock()
        with mock.patch.dict("sys.modules", {"boto3": fake_boto, "botocore": fake_botocore,
                                             "botocore.config": fake_botocore.config}):
            report = quiet(lambda_collector.collect_account, settings, "2026-11-27", START, END,
                           session_factory=lambda: session)
        self.assertFalse(report["metadata"]["complete"])
        self.assertIn("ConfiguredAccountMismatch", report["metadata"]["errors"][0])
        trail.lookup_events.assert_not_called()

    def test_collect_account_queries_regions_in_parallel(self):
        session = mock.Mock(region_name="eu-north-1")
        sts, ec2 = mock.Mock(), mock.Mock()
        sts.get_caller_identity.return_value = {"Account": "123456789012"}
        ec2.describe_regions.return_value = {"Regions": [{"RegionName": "eu-north-1", "OptInStatus": "opt-in-not-required"}]}
        session.get_partition_for_region.return_value = "aws"
        trails = {}

        def client(name, region_name=None, **_):
            if name == "cloudtrail":
                trail = trails.setdefault(region_name, mock.Mock())
                records = [e for e in events() if e["awsRegion"] == region_name]

                def lookup(**kwargs):
                    attribute = kwargs["LookupAttributes"][0]
                    chosen = [e for e in records if (attribute["AttributeKey"] == "ReadOnly" and e.get("readOnly") is False)
                              or (attribute["AttributeKey"] == "EventSource" and e["eventSource"] == attribute["AttributeValue"])
                              or (attribute["AttributeKey"] == "ReadOnly" and e.get("eventType") == "AwsConsoleSignIn")]
                    return {"Events": [{"EventId": e["eventID"], "CloudTrailEvent": json.dumps(e)} for e in chosen]}
                trail.lookup_events.side_effect = lookup
                return trail
            return {"sts": sts, "ec2": ec2}[name]
        session.client.side_effect = client
        settings = {"account_id": "123456789012", "account_name": "n", "account_tag": "t", "regions": "all",
                    "region_concurrency": 4}
        fake_botocore = mock.Mock()
        with mock.patch.dict("sys.modules", {"boto3": mock.Mock(), "botocore": fake_botocore,
                                             "botocore.config": fake_botocore.config}), \
                mock.patch.object(cloudtrail_collector.Pacer, "__call__", lambda self: None):
            report = quiet(lambda_collector.collect_account, settings, "2026-11-27", START, END,
                           session_factory=lambda: session)
        self.assertTrue(report["metadata"]["complete"], report["metadata"]["errors"])
        self.assertEqual(report["metadata"]["regions"], ["eu-north-1", "us-east-1"])
        self.assertEqual({e["event_id"] for e in report["events"]}, {"e1", "e2", "e3", "e4", "e5"})


class SummaryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.lark = FakeLark()
        lambda_collector.write_sheet(self.lark, direct_report("123456789012"), "01")
        second = direct_report("210987654321")
        second["metadata"]["account_tag"] = "uat-预生产"
        lambda_collector.write_sheet(self.lark, second, "02")
        self.lark.ensure_sheet("Sheet1")  # 不在 LARK_SHEETS 中的普通工作表

    def test_one_pdf_per_account_and_private_archive(self):
        config = config_for(self.directory.name)
        code = quiet(summary.run, config, "2026-11-27", now=NOW, client=self.lark)
        self.assertEqual(code, 0)
        pdfs = sorted(Path(config["OUTPUT_DIRECTORY"]).rglob("*.pdf"))
        self.assertEqual([p.name for p in pdfs], ["123456789012-2026-11-27-aws操作审计.pdf",
                                                  "210987654321-2026-11-27-aws操作审计.pdf"])
        self.assertTrue(all(p.read_bytes().startswith(b"%PDF-") for p in pdfs))
        saved = json.loads((Path(config["OUTPUT_DIRECTORY"]) / "123456789012/2026-11-27/report.json").read_text("utf-8"))
        self.assertEqual(saved["actors"], summarize_identities(direct_report()["events"]))
        self.assertEqual(len(saved["events"]), len(direct_report()["events"]))

    def test_one_mail_with_all_accounts_in_sheet_order_and_daily_limit(self):
        config = config_for(self.directory.name, AUTO_MAIL_MAX_PER_DAY=1, SMTP_HOST="smtp.example.com",
                            SMTP_USERNAME="a@example.com", SMTP_AUTH_CODE="x", MAIL_RECIPIENTS=["b@example.com"])
        sent = []

        def fake_send(config, attachments, body, subject=None, *, html_body=None):
            sent.append({"attachments": [Path(a).name for a in attachments], "body": body, "subject": subject,
                         "html": html_body})
            return {"smtp_accepted": True, "recipients": ["b@example.com"], "message_id": "<m>",
                    "attachment_count": len(attachments)}
        with mock.patch("smtp_sender.send_reports", side_effect=fake_send):
            first = quiet(summary.run, config, "2026-11-27", send_mail=True, automatic_mail=True, now=NOW, client=self.lark)
            second = quiet(summary.run, config, "2026-11-27", send_mail=True, automatic_mail=True, now=NOW, client=self.lark)
        self.assertEqual((first, second), (0, 0))
        self.assertEqual(len(sent), 1)
        mail = sent[0]
        self.assertEqual(len(mail["attachments"]), 2)
        self.assertEqual(mail["subject"], "AWS账号操作审计日报 2026-11-27")
        self.assertIn("2026-11-26 10:00:00 至 2026-11-27 10:00:00", mail["body"])
        self.assertIn("账号总数：2", mail["body"])
        self.assertLess(mail["body"].index("prod-支付-123456789012"), mail["body"].index("uat-预生产-210987654321"))
        self.assertIn("<table", mail["html"])

    def test_stale_or_unfinished_sheets_are_incomplete_not_zero(self):
        old_start, old_end = datetime(2026, 11, 25, 2, tzinfo=timezone.utc), datetime(2026, 11, 26, 2, tzinfo=timezone.utc)
        stale = cloudtrail_collector.build_report([], audit_date="2026-11-26", start=old_start, end=old_end,
                                                  account_id="210987654321", regions=["us-east-1"])
        lambda_collector.write_sheet(self.lark, stale, "02")
        sheet = self.lark.sheets["01"]
        meta = codec.parse_meta(sheet["rows"][0][:3])
        meta["status"] = "writing"
        sheet["rows"][0][:3] = codec.meta_row(meta)
        config = config_for(self.directory.name)
        reports = quiet(summary.load_reports, config, self.lark, "2026-11-27", START, END)
        self.assertEqual([r["metadata"]["complete"] for r in reports], [False, False])
        self.assertIn("写入未完成", reports[0]["metadata"]["errors"][0])
        self.assertIn("2026-11-26", reports[1]["metadata"]["errors"][0])
        self.assertEqual(quiet(summary.run, config, "2026-11-27", now=NOW, client=self.lark), 2)
        self.assertEqual(len(list(Path(config["OUTPUT_DIRECTORY"]).rglob("*.pdf"))), 2)

    def test_missing_and_duplicate_sheets(self):
        lambda_collector.write_sheet(self.lark, direct_report("123456789012"), "03")
        config = config_for(self.directory.name, LARK_SHEETS=["01", "03", "04"])
        reports = quiet(summary.load_reports, config, self.lark, "2026-11-27", START, END)
        self.assertTrue(reports[0]["metadata"]["complete"])
        self.assertIn("重复", reports[1]["metadata"]["errors"][0])
        self.assertIn("不存在", reports[2]["metadata"]["errors"][0])
        self.assertEqual(reports[2]["metadata"]["account_id"], "sheet-04")

    def test_collector_errors_flow_to_summary(self):
        lambda_collector.write_sheet(self.lark, direct_report("123456789012", errors=["eu-north-1：失败"]), "01")
        config = config_for(self.directory.name)
        reports = quiet(summary.load_reports, config, self.lark, "2026-11-27", START, END)
        self.assertFalse(reports[0]["metadata"]["complete"])
        self.assertTrue(reports[1]["metadata"]["complete"])

    def test_check_lark_and_config_validation(self):
        config = config_for(self.directory.name)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(summary.check_lark(config, "2026-11-27", now=NOW, client=self.lark), 0)
        self.assertIn("[01] prod-支付-123456789012", out.getvalue())
        for override in ({"LARK_SPREADSHEET_TOKEN": ""}, {"LARK_SHEETS": []}, {"LARK_SHEETS": ["01", "01"]},
                         {"REPORT_END_TIME": "9:00"}):
            with self.assertRaises(ValueError):
                config_for(self.directory.name, **override)
        config_for(self.directory.name)
        with self.assertRaises(ValueError):
            settings.load_settings(Path(self.directory.name) / "config.json", require_mail=True)
        self.assertEqual(summary.main(["--config", str(Path(self.directory.name) / "config.json"), "--check-config"]), 0)

    def test_window_is_previous_day_ten_to_today_ten(self):
        import report_window
        self.assertEqual(report_window.report_window(None, "10:00", "10:00", NOW), ("2026-11-27", START, END))
        early = datetime(2026, 11, 27, 1, 59, tzinfo=timezone.utc)  # 北京 09:59，当日窗口未结束
        self.assertEqual(report_window.report_window(None, "10:00", "10:00", early)[0], "2026-11-26")
        with self.assertRaises(ValueError):
            report_window.report_window("2026-11-27", "10:00", "10:00", early)


class ClientTests(unittest.TestCase):
    def test_token_cache_retry_and_errors_never_leak_secret(self):
        responses = [
            {"code": 0, "tenant_access_token": "t-1", "expire": 7200},
            {"code": 99991400, "msg": "rate limited"},
            {"code": 0, "data": {"sheets": [{"sheet_id": "s1", "title": "01", "index": 0,
                                              "grid_properties": {"row_count": 5, "column_count": 20}}]}},
            {"code": 99991672, "msg": "Access denied", "error": {"log_id": "L1"}},
        ]
        seen = []

        class Response(io.BytesIO):
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def opener(request, timeout=None):
            seen.append((request.get_method(), request.full_url, request.headers.get("Authorization")))
            return Response(json.dumps(responses.pop(0)).encode())
        client = LarkSheetsClient("cli_x", "super-secret", "ICCKsRdaJhCzMItd25plkoBMgNe",
                                  opener=opener, sleep=lambda _: None)
        self.assertEqual(client.list_sheets()[0]["row_count"], 5)
        with self.assertRaises(LarkApiError) as caught:
            client.read_rows("s1", 1, 1, 3)
        self.assertIn("99991672", str(caught.exception))
        self.assertIn("L1", str(caught.exception))
        self.assertNotIn("super-secret", str(caught.exception))
        self.assertEqual(sum(1 for item in seen if item[1].endswith("tenant_access_token/internal")), 1)
        self.assertTrue(all(item[2] == "Bearer t-1" for item in seen[1:]))
        self.assertIn("/values/s1!A1:C1?", seen[-1][1])

    def test_rejects_bad_settings(self):
        with self.assertRaises(ValueError):
            LarkSheetsClient("", "s", "ICCKsRdaJhCzMItd25plkoBMgNe")
        with self.assertRaises(ValueError):
            LarkSheetsClient("a", "s", "bad/token")
        with self.assertRaises(ValueError):
            LarkSheetsClient("a", "s", "ICCKsRdaJhCzMItd25plkoBMgNe", domain="http://open.larksuite.com")


if __name__ == "__main__":
    unittest.main()
