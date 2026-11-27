"""汇总端私有配置（JSON / JSONC）。读取和校验时不访问 Lark 或 SMTP，报错信息不回显密钥。"""
from __future__ import annotations

import json
from pathlib import Path
import re

from report_window import DEFAULT_END_TIME, DEFAULT_START_TIME, parse_clock
from settings_jsonc import strip_json_comments
from smtp_sender import validate_mail_config

DEFAULT_DOMAIN = "https://open.larksuite.com"


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("配置存在重复字段")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("非 JSON 数值常量")


def _text(raw, key, default=""):
    value = raw.get(key, default)
    if not isinstance(value, str) or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(f"{key} 必须为无控制字符的字符串")
    return value.strip()


def load_settings(path, *, require_mail=False):
    source = Path(path).expanduser().resolve()
    try:
        raw = json.loads(strip_json_comments(source.read_text(encoding="utf-8-sig")),
                         object_pairs_hook=_unique, parse_constant=_reject_constant)
    except (OSError, ValueError, UnicodeError):
        raise ValueError(f"无法读取有效的 UTF-8 JSON/JSONC 配置：{source}；请检查路径、权限和语法") from None
    if not isinstance(raw, dict):
        raise ValueError("配置必须为 JSON 对象")
    config = validate_mail_config(raw, require_complete=require_mail)

    for key in ("LARK_APP_ID", "LARK_APP_SECRET", "LARK_SPREADSHEET_TOKEN"):
        config[key] = _text(raw, key)
        if not config[key]:
            raise ValueError(f"请填写 {key}")
    if not re.fullmatch(r"[A-Za-z0-9]{10,64}", config["LARK_SPREADSHEET_TOKEN"]):
        raise ValueError("LARK_SPREADSHEET_TOKEN 格式无效（取电子表格链接 /sheets/ 后面那一段）")
    domain = _text(raw, "LARK_OPEN_DOMAIN", DEFAULT_DOMAIN) or DEFAULT_DOMAIN
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+/?", domain):
        raise ValueError("LARK_OPEN_DOMAIN 必须为 https://open.larksuite.com 或 https://open.feishu.cn")
    config["LARK_OPEN_DOMAIN"] = domain.rstrip("/")
    sheets = raw.get("LARK_SHEETS")
    if (not isinstance(sheets, list) or not sheets
            or any(not isinstance(item, str) or not item.strip() for item in sheets)):
        raise ValueError('LARK_SHEETS 必须为非空工作表名称数组，例如 ["01", "02"]，每个账号的 Lambda 写一个工作表')
    sheets = [item.strip() for item in sheets]
    if len(set(sheets)) != len(sheets):
        raise ValueError("LARK_SHEETS 不能重复")
    config["LARK_SHEETS"] = sheets

    for key, default in (("REPORT_START_TIME", DEFAULT_START_TIME), ("REPORT_END_TIME", DEFAULT_END_TIME)):
        config[key] = _text(raw, key, default)
        parse_clock(config[key], key)

    def local_path(key, default):
        item = Path(_text(raw, key, default) or default).expanduser()
        return str(item.resolve() if item.is_absolute() else (source.parent / item).resolve())

    config["OUTPUT_DIRECTORY"] = local_path("OUTPUT_DIRECTORY", "reports")
    config["STATE_DIRECTORY"] = local_path("STATE_DIRECTORY", ".state")
    if Path(config["OUTPUT_DIRECTORY"]) == Path(config["STATE_DIRECTORY"]):
        raise ValueError("OUTPUT_DIRECTORY 与 STATE_DIRECTORY 必须分开")
    for key in ("OUTPUT_DIRECTORY", "STATE_DIRECTORY"):
        if source == Path(config[key]) or Path(config[key]) in source.parents:
            raise ValueError(f"{key} 不能包含或覆盖私有配置文件")
    if config["PDF_FONT_PATH"]:
        config["PDF_FONT_PATH"] = local_path("PDF_FONT_PATH", "")
    return config
