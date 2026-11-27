#!/usr/bin/env python3
"""定时任务入口：汇总最近一个已结束的北京时间窗口，并按每日自动额度发送邮件。"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

import summary  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=summary.DEFAULT_CONFIG)
    parser.add_argument("--date", help="手工补发指定报表日 YYYY-MM-DD；不指定则最近已结束窗口")
    args = parser.parse_args(argv)
    command = ["--config", args.config, "--send-mail", "--automatic-mail"]
    if args.date:
        command += ["--date", args.date]
    return summary.main(command)


if __name__ == "__main__":
    raise SystemExit(main())
