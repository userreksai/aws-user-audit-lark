#!/usr/bin/env python3
"""打包 Lambda 采集端：生成 dist/aws-user-audit-lark-lambda.zip（Windows / Linux 通用）。

用法：python lambda/build_lambda.py
上传：Lambda 控制台 → 代码 → 上传自 → .zip 文件；处理程序 lambda_function.lambda_handler
Lambda 运行时自带 boto3，压缩包只包含本项目的纯 Python 文件和离线中文词典，无第三方依赖。
"""
from __future__ import annotations

from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parent
FILES = (
    "lambda_function.py",
    "cloudtrail_collector.py",
    "event_rules.py",
    "event_catalog.py",
    "aws-event-translations.json",
    "report_window.py",
    "sheet_format.py",
    "lark_sheets.py",
)


def build(target=None):
    target = Path(target) if target else ROOT.parent / "dist" / "aws-user-audit-lark-lambda.zip"
    target.parent.mkdir(parents=True, exist_ok=True)
    missing = [name for name in FILES if not (ROOT / name).is_file()]
    if missing:
        raise SystemExit("缺少文件：" + ", ".join(missing))
    temporary = target.with_suffix(".zip.tmp")
    with zipfile.ZipFile(temporary, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name in FILES:
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, (ROOT / name).read_bytes())
    temporary.replace(target)
    print(f"已生成 {target}（{target.stat().st_size / 1024 / 1024:.1f} MB）")
    return target


if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else None)
