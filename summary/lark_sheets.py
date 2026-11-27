"""Lark / 飞书电子表格（Sheets）最小客户端，仅使用 Python 标准库。

Lambda 采集端与汇总端各带一份相同副本（tests 会校验一致）：
- 自建应用 App ID / App Secret 获取 tenant_access_token（缓存，提前 5 分钟刷新）
- 查询 / 新增工作表、增加行列、按范围写入、删除行、读取范围

错误信息只包含 Lark 返回的 code/msg/log_id，不包含 App Secret 或 token。
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_DOMAIN = "https://open.larksuite.com"
# 单次读写：官方写入上限 5000 行 / 100 列；含大段请求参数时还按字符数分批，留足余量。
WRITE_CHUNK_ROWS = 1000
WRITE_CHUNK_CHARS = 2_000_000
READ_CHUNK_ROWS = 500
DELETE_CHUNK_ROWS = 5000

# token 失效：清缓存后重试
_TOKEN_CODES = {99991661, 99991663, 99991664, 99991668, 99991669}
# 限流 / 服务端繁忙：退避后重试
_RETRY_CODES = {99991400, 90217, 1310217, 1310235, 1310242}


class LarkApiError(RuntimeError):
    def __init__(self, action, code, msg="", log_id=""):
        self.action, self.code, self.msg, self.log_id = action, code, msg, log_id
        text = f"Lark {action} 失败：code={code} msg={msg}"
        if log_id:
            text += f" log_id={log_id}"
        super().__init__(text)


def column_letter(index):
    """1 -> A, 26 -> Z, 27 -> AA。"""
    if index < 1:
        raise ValueError("列序号从 1 开始")
    letters = ""
    while index:
        index, rest = divmod(index - 1, 26)
        letters = chr(65 + rest) + letters
    return letters


def cell_text(value):
    """把读取到的单元格统一成字符串；兼容链接、@人等富文本分段。"""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, (int, float)):
        return str(int(value)) if float(value).is_integer() else str(value)
    if isinstance(value, list):
        return "".join(cell_text(part.get("text", part.get("link", "")) if isinstance(part, dict) else part)
                       for part in value)
    if isinstance(value, dict):
        return cell_text(value.get("text", value.get("link", "")))
    return str(value)


class LarkSheetsClient:
    def __init__(self, app_id, app_secret, spreadsheet_token, *, domain=DEFAULT_DOMAIN,
                 opener=None, sleep=time.sleep, timeout=30, max_attempts=5):
        for name, value in (("App ID", app_id), ("App Secret", app_secret), ("电子表格 token", spreadsheet_token)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Lark {name} 不能为空")
        if not re.fullmatch(r"[A-Za-z0-9]{10,64}", spreadsheet_token.strip()):
            raise ValueError("Lark 电子表格 token 格式无效（取链接 /sheets/ 后面那一段）")
        domain = (domain or DEFAULT_DOMAIN).rstrip("/")
        parsed = urllib.parse.urlsplit(domain)
        if parsed.scheme != "https" or not parsed.hostname or parsed.path not in ("", "/"):
            raise ValueError("Lark 开放平台地址必须为 https://open.larksuite.com 或 https://open.feishu.cn 形式")
        self.app_id, self._secret = app_id.strip(), app_secret.strip()
        self.token = spreadsheet_token.strip()
        self.base = domain + "/open-apis"
        self._open = opener or urllib.request.urlopen
        self._sleep, self._timeout, self._attempts = sleep, timeout, max_attempts
        self._tenant_token, self._expire_at = None, 0.0

    # ---------------------------------------------------------------- 基础请求
    def _http(self, method, url, body=None, token=None):
        headers = {"Content-Type": "application/json; charset=utf-8"}
        if token:
            headers["Authorization"] = "Bearer " + token
        data = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._open(request, timeout=self._timeout) as response:
                status, raw = getattr(response, "status", 200), response.read()
        except urllib.error.HTTPError as exc:
            status, raw = exc.code, exc.read()
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError):
            payload = {"code": status, "msg": "非 JSON 响应"}
        if not isinstance(payload, dict):
            payload = {"code": status, "msg": "响应格式无效"}
        payload.setdefault("code", 0 if status < 400 else status)
        return status, payload

    def tenant_token(self):
        now = time.time()
        if self._tenant_token and now < self._expire_at:
            return self._tenant_token
        last = None
        for attempt in range(1, self._attempts + 1):
            try:
                status, payload = self._http("POST", self.base + "/auth/v3/tenant_access_token/internal",
                                             {"app_id": self.app_id, "app_secret": self._secret})
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last = LarkApiError("获取 tenant_access_token", type(exc).__name__)
                self._sleep(min(2 ** attempt, 20))
                continue
            if payload.get("code") == 0 and payload.get("tenant_access_token"):
                self._tenant_token = payload["tenant_access_token"]
                self._expire_at = now + int(payload.get("expire", 7200)) - 300
                return self._tenant_token
            last = LarkApiError("获取 tenant_access_token", payload.get("code"), payload.get("msg", ""))
            if status < 500 and payload.get("code") not in _RETRY_CODES:
                break
            self._sleep(min(2 ** attempt, 20))
        raise last

    def call(self, method, path, body=None, *, query=None, action="请求"):
        url = self.base + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        last = None
        for attempt in range(1, self._attempts + 1):
            try:
                status, payload = self._http(method, url, body, self.tenant_token())
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last = LarkApiError(action, type(exc).__name__)
                self._sleep(min(2 ** attempt, 20))
                continue
            code = payload.get("code")
            if code == 0:
                return payload.get("data") or {}
            error = payload.get("error") if isinstance(payload.get("error"), dict) else {}
            last = LarkApiError(action, code, str(payload.get("msg", ""))[:300], str(error.get("log_id", "")))
            if code in _TOKEN_CODES:
                self._tenant_token = None
                continue
            if code in _RETRY_CODES or status == 429 or status >= 500:
                self._sleep(min(2 ** attempt, 20))
                continue
            break
        raise last

    def _range(self, sheet_id, first_column, first_row, last_column, last_row):
        return f"{sheet_id}!{column_letter(first_column)}{first_row}:{column_letter(last_column)}{last_row}"

    # ---------------------------------------------------------------- 工作表
    def list_sheets(self):
        data = self.call("GET", f"/sheets/v3/spreadsheets/{self.token}/sheets/query", action="查询工作表")
        sheets = []
        for item in data.get("sheets") or []:
            grid = item.get("grid_properties") or {}
            sheets.append({"sheet_id": item.get("sheet_id", ""), "title": str(item.get("title", "")),
                           "index": item.get("index", 0), "row_count": int(grid.get("row_count") or 0),
                           "column_count": int(grid.get("column_count") or 0)})
        return sorted(sheets, key=lambda sheet: sheet["index"])

    def find_sheet(self, title):
        for sheet in self.list_sheets():
            if sheet["title"] == title:
                return sheet
        return None

    def ensure_sheet(self, title):
        sheet = self.find_sheet(title)
        if sheet:
            return sheet
        self.call("POST", f"/sheets/v2/spreadsheets/{self.token}/sheets_batch_update",
                  {"requests": [{"addSheet": {"properties": {"title": title}}}]}, action="新增工作表")
        sheet = self.find_sheet(title)
        if not sheet:
            raise LarkApiError("新增工作表", "not_found", f"已请求新增工作表 {title}，但查询不到")
        return sheet

    # ---------------------------------------------------------------- 读写
    @staticmethod
    def _chunks(rows):
        """按行数和字符数切分，返回 (起始偏移, 行列表)。"""
        start, size = 0, 0
        for index, row in enumerate(rows):
            length = sum(len(str(cell)) for cell in row) + 8 * len(row)
            if index > start and (index - start >= WRITE_CHUNK_ROWS or size + length > WRITE_CHUNK_CHARS):
                yield start, rows[start:index]
                start, size = index, 0
            size += length
        if start < len(rows):
            yield start, rows[start:]

    def write_rows(self, sheet_id, first_row, rows, width):
        """覆盖写入从 first_row 开始的连续行（A 列起）。"""
        for offset, chunk in self._chunks(rows):
            start = first_row + offset
            self.call("PUT", f"/sheets/v2/spreadsheets/{self.token}/values",
                      {"valueRange": {"range": self._range(sheet_id, 1, start, width, start + len(chunk) - 1),
                                      "values": chunk}}, action="写入单元格")

    def add_rows(self, sheet_id, count):
        """在工作表末尾增加空白行（官方“增加行列”接口，单次最多 5000 行）。"""
        while count > 0:
            step = min(count, DELETE_CHUNK_ROWS)
            self.call("POST", f"/sheets/v2/spreadsheets/{self.token}/dimension_range",
                      {"dimension": {"sheetId": sheet_id, "majorDimension": "ROWS", "length": step}},
                      action="增加行")
            count -= step

    def add_columns(self, sheet_id, count):
        """在工作表末尾增加列（新建工作表默认列数可能少于本程序需要的列数）。"""
        if count > 0:
            self.call("POST", f"/sheets/v2/spreadsheets/{self.token}/dimension_range",
                      {"dimension": {"sheetId": sheet_id, "majorDimension": "COLUMNS", "length": count}},
                      action="增加列")

    def delete_rows(self, sheet_id, first_row, last_row):
        """删除 [first_row, last_row] 行（从 1 计数，含两端），自底向上分批。"""
        end = last_row
        while end >= first_row:
            start = max(first_row, end - DELETE_CHUNK_ROWS + 1)
            self.call("DELETE", f"/sheets/v2/spreadsheets/{self.token}/dimension_range",
                      {"dimension": {"sheetId": sheet_id, "majorDimension": "ROWS",
                                     "startIndex": start, "endIndex": end}}, action="删除行")
            end = start - 1

    def read_rows(self, sheet_id, first_row, last_row, width):
        """读取 [first_row, last_row] 行，返回字符串二维数组（缺失单元格补空串）。"""
        result = []
        for start in range(first_row, last_row + 1, READ_CHUNK_ROWS):
            end = min(last_row, start + READ_CHUNK_ROWS - 1)
            cell_range = self._range(sheet_id, 1, start, width, end)
            data = self.call("GET", f"/sheets/v2/spreadsheets/{self.token}/values/"
                             + urllib.parse.quote(cell_range, safe="!:"),
                             query={"valueRenderOption": "ToString", "dateTimeRenderOption": "FormattedString"},
                             action="读取单元格")
            values = (data.get("valueRange") or {}).get("values") or []
            for index in range(end - start + 1):
                row = values[index] if index < len(values) and isinstance(values[index], list) else []
                row = [cell_text(value) for value in row][:width]
                result.append(row + [""] * (width - len(row)))
        return result
