"""CloudTrail 管理事件采集、分类、身份识别与脱敏（Lambda 端）。

- 每个区域两类查询：ReadOnly=false 的写操作，以及 Secrets Manager 全部事件
- 普通只读（readOnly=true）忽略，Secrets Manager 查看保留
- 按 EventID 去重；分类：新增 / 修改 / 删除 / Secrets Manager 查看 / 登录信息 / 其他操作
- 请求参数与响应字段中的密码、密钥、Token、环境变量等敏感字段脱敏后才写入表格
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import time

from report_window import BEIJING

UTC = timezone.utc
CATEGORIES = ("新增", "修改", "删除", "Secrets Manager 查看", "登录信息", "其他操作")
READ_PREFIXES = ("Get", "List", "Describe", "Lookup", "Search", "BatchGet", "BatchDescribe", "Head", "Check", "Validate", "Preview", "Scan", "Query")
CREATE_PREFIXES = ("Create", "Add", "Allocate", "Associate", "Attach", "Authorize", "Register", "Import", "Copy", "Purchase", "Subscribe", "Assign", "Upload")
DELETE_PREFIXES = ("Delete", "Remove", "Revoke", "Detach", "Disassociate", "Deregister", "Terminate", "Release", "Unassign", "Unsubscribe")
MODIFY_PREFIXES = ("Update", "Modify", "Put", "Set", "Enable", "Disable", "Start", "Stop", "Reboot", "Reset", "Restore", "Rotate", "Tag", "Untag", "Cancel", "Apply", "Accept", "Reject", "Replace", "Change", "Renew", "Confirm", "Promote", "Revoke", "Execute", "Send", "Invoke", "Publish", "Deploy")
EXACT_CATEGORIES = {"RunInstances": "新增", "RunTask": "新增", "RunJobFlow": "新增"}
RESOURCE_KEYS = {"secretid", "secretidlist", "instanceid", "instanceids", "groupid", "groupname", "username", "rolename", "policyarn", "functionname", "bucketname", "tablename", "dbinstanceidentifier", "dbclusteridentifier", "loadbalancerarn", "resourcearn", "resourceid", "trailname", "keyid", "loggroupname", "name"}
SENSITIVE_KEYS = {"secretstring", "secretbinary", "secretaccesskey", "accesskeyid", "sessiontoken", "securitytoken", "password", "plaintext", "privatekey", "authorization", "apikey", "userdata", "accesstoken", "refreshtoken", "clientsecret", "keymaterial", "credentials", "credential", "secret", "token", "tokenvalue", "binarysecret", "samlassertion", "webidentitytoken", "tokencode", "clientassertion", "codeverifier", "subjecttoken", "identitytoken"}
ACTION_TEXT = {
    "ModifyInstanceAttribute": "修改 EC2 实例属性", "RunInstances": "创建 EC2 实例",
    "TerminateInstances": "终止 EC2 实例", "StopInstances": "停止 EC2 实例", "StartInstances": "启动 EC2 实例",
    "AuthorizeSecurityGroupIngress": "新增安全组入站规则", "AuthorizeSecurityGroupEgress": "新增安全组出站规则",
    "RevokeSecurityGroupIngress": "删除安全组入站规则", "RevokeSecurityGroupEgress": "删除安全组出站规则",
    "ModifySecurityGroupRules": "修改安全组规则", "CreateUser": "创建 IAM 用户", "DeleteUser": "删除 IAM 用户",
    "CreateAccessKey": "创建访问密钥（密钥内容脱敏）", "DeleteAccessKey": "删除访问密钥",
    "UpdateAccessKey": "修改访问密钥状态", "AttachUserPolicy": "给用户添加托管策略",
    "DetachUserPolicy": "移除用户的托管策略", "PutUserPolicy": "设置用户内联策略（创建或覆盖）",
    "PutRolePolicy": "设置角色内联策略（创建或覆盖）", "UpdateAssumeRolePolicy": "修改角色信任策略",
    "CreateSecret": "创建 Secret", "UpdateSecret": "修改 Secret 配置或值（敏感值不可见）",
    "PutSecretValue": "写入 Secret 版本（敏感值不可见）", "DeleteSecret": "删除或计划删除 Secret",
    "RestoreSecret": "恢复 Secret", "RotateSecret": "轮换 Secret", "GetSecretValue": "读取 Secret 值（报告不含值）",
    "BatchGetSecretValue": "批量读取 Secret 值（报告不含值）", "DescribeSecret": "查看 Secret 元数据",
    "ListSecrets": "查看 Secret 列表", "GetResourcePolicy": "查看资源策略", "CreateBucket": "创建 S3 存储桶",
    "DeleteBucket": "删除 S3 存储桶", "PutBucketPolicy": "设置存储桶策略（创建或覆盖）",
    "UpdateFunctionConfiguration": "修改 Lambda 函数配置", "UpdateFunctionCode": "修改 Lambda 函数代码",
    "ModifyDBInstance": "修改 RDS 实例配置", "DeleteDBInstance": "删除 RDS 实例",
    "ConsoleLogin": "登录 AWS 控制台", "CheckMfa": "检查登录 MFA 验证",
    "GetSigninToken": "获取控制台登录令牌", "SwitchRole": "切换控制台登录角色",
}


def parse_time(value):
    if isinstance(value, datetime):
        result = value
    elif isinstance(value, (int, float)):
        result = datetime.fromtimestamp(value, UTC)
    else:
        result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("事件时间缺少 UTC/时区标识")
    return result.astimezone(UTC)


def key_name(value):
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def sensitive_key(key):
    name = key_name(key)
    return name in SENSITIVE_KEYS or any(part in name for part in ("password", "privatekey", "secretaccesskey", "sessiontoken"))


def redact(value):
    """字段级最小化；自定义自由文本仍应由持有人按敏感报告保管。"""
    if isinstance(value, dict):
        result = {}
        for key, child in value.items():
            name = key_name(key)
            if sensitive_key(key):
                result[key] = "[REDACTED]"
            elif name in {"environment", "environmentvariables", "variables", "env"}:
                result[key] = "[REDACTED: environment values]"
            elif name == "value" and sensitive_key(value.get("key", value.get("name", ""))):
                result[key] = "[REDACTED]"
            else:
                result[key] = redact(child)
        return result
    if isinstance(value, list):
        return [redact(child) for child in value]
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith(("{", "[")):
            try:
                return json.dumps(redact(json.loads(value)), ensure_ascii=False)
            except (ValueError, TypeError):
                pass
        value = re.sub(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", "[REDACTED_ACCESS_KEY]", value)
        return re.sub(r"(?i)((?:password|secretaccesskey|sessiontoken|authorization)\s*[:=]\s*)[^\s,;]+", r"\1[REDACTED]", value)
    return value


def is_secrets(event):
    return str(event.get("eventSource", "")).startswith("secretsmanager.")


def is_login(event):
    return event.get("eventType") == "AwsConsoleSignIn" or (
        str(event.get("eventSource", "")).startswith("signin.")
        and event.get("eventName") in {"ConsoleLogin", "CheckMfa", "GetSigninToken", "SwitchRole"}
    )


def classify_event(event):
    name = event.get("eventName", "")
    if is_login(event):
        return "登录信息", "AWS 控制台登录事件"
    read_only = event.get("readOnly")
    if isinstance(read_only, str):
        read_only = {"true": True, "false": False}.get(read_only.lower())
    if read_only is True:
        return ("Secrets Manager 查看", "CloudTrail readOnly=true") if is_secrets(event) else (None, "忽略普通只读")
    from event_rules import lookup_action
    action = lookup_action(event)
    if action:
        basis = "按服务和 API 对应的 AWS 功能说明归类"
        if action["kind"] == "credential_session":
            basis += "；身份会话/临时凭据请求，不代表控制台登录或资源配置变更"
        elif action["kind"] == "ordinary_read":
            basis += "；已核对为普通查看，忽略失败请求可能携带的非只读标记"
        elif action["kind"] == "resource_use":
            basis += "；服务能力调用，不认定为资源增删改"
        return action["category"], basis
    confirmed_write = read_only is False or event.get("_matched_write_query") is True
    if not confirmed_write and name.startswith(READ_PREFIXES):
        return ("Secrets Manager 查看", "readOnly 缺失，按 API 名称推断") if is_secrets(event) else (None, "readOnly 缺失，按 API 名称忽略只读")
    basis = "CloudTrail readOnly=false；增删改按 API 名称推断" if confirmed_write else "readOnly 缺失；增删改按 API 名称推断"
    if name in EXACT_CATEGORIES:
        return EXACT_CATEGORIES[name], basis
    for prefixes, category in ((CREATE_PREFIXES, "新增"), (DELETE_PREFIXES, "删除"), (MODIFY_PREFIXES, "修改")):
        if name.startswith(prefixes):
            if name.startswith("Put"):
                basis += "；Put 可能创建或覆盖，不能证明已有资源发生修改"
            return category, basis
    return "其他操作", basis + "；未匹配分类规则"


def actor_info(event, lookup):
    identity = event.get("userIdentity") or {}
    context = identity.get("sessionContext") or {}
    issuer = context.get("sessionIssuer") or {}
    kind = identity.get("type", "Unknown")
    arn = identity.get("arn", "")
    behalf = identity.get("onBehalfOf") or {}
    if kind == "IAMUser":
        actor = identity.get("userName") or lookup.get("Username") or arn
    elif kind == "Root":
        actor = "Root"
    elif kind == "AssumedRole":
        role = issuer.get("userName") or issuer.get("arn") or "角色未知"
        actor = f"角色 {role} / 会话 {arn.rsplit('/', 1)[-1] or identity.get('principalId', '未知')}"
    elif kind == "IdentityCenterUser" or behalf:
        actor = "Identity Center 用户ID " + str(behalf.get("userId") or identity.get("principalId") or "未知")
    elif kind == "AWSService" or identity.get("invokedBy"):
        actor = "AWS 服务 " + str(identity.get("invokedBy") or identity.get("principalId") or "未知")
    else:
        actor = identity.get("userName") or lookup.get("Username") or arn or identity.get("principalId") or "未知身份"
    return actor, {"type": kind, "arn": arn, "principal_id": identity.get("principalId", ""),
                   "role_arn": issuer.get("arn", ""), "source_identity": context.get("sourceIdentity", ""),
                   "on_behalf_of": behalf, "note": "角色会话名不等同于已确认的自然人" if kind == "AssumedRole" else ""}


def resource_names(event, lookup):
    names = []
    for item in (event.get("resources") or []) + (lookup.get("Resources") or []):
        if isinstance(item, dict):
            value = item.get("ARN") or item.get("arn") or item.get("ResourceName")
            if value:
                names.append(str(value))

    def visit(value):
        if isinstance(value, dict):
            for key, child in value.items():
                normalized = key_name(key)
                if not sensitive_key(key) and (normalized in RESOURCE_KEYS or normalized.endswith("arn")):
                    if isinstance(child, (str, int)):
                        names.append(f"{key}={child}")
                    elif isinstance(child, list) and all(isinstance(x, (str, int)) for x in child):
                        names.extend(f"{key}={x}" for x in child)
                if not sensitive_key(key) and normalized not in {"environment", "variables", "env", "policydocument", "policy", "tags"}:
                    visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)
    visit(redact(event.get("requestParameters")))
    # 新建资源的 ID 经常只在响应中。只提取已知 ID，不获取资源当前配置。
    visit(redact(event.get("responseElements")))
    return list(dict.fromkeys(names)) or ["日志未提供可识别资源；请查看请求参数"]


def has_response_failure(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if key_name(key) in {"errors", "error", "errorcode", "unsuccessful", "failures", "failed"} and child:
                return True
            if key_name(key) in {"success", "return"} and child is False:
                return True
            if key_name(key) in {"consolelogin", "checkmfa", "getsignintoken", "switchrole"} and str(child).lower() in {"failure", "failed"}:
                return True
            if has_response_failure(child):
                return True
    elif isinstance(value, list):
        return any(has_response_failure(child) for child in value)
    return False


def parameter_summary(parameters):
    """提供易读的提交值摘要；不把请求参数冒充配置前后差异。"""
    if not parameters:
        return "日志未提供请求参数；无法确认具体字段值。"
    labels = {"instanceType": "实例类型", "instanceId": "实例 ID", "groupId": "安全组 ID",
              "fromPort": "起始端口", "toPort": "结束端口", "ipProtocol": "协议", "cidrIp": "来源网段",
              "secretId": "Secret", "userName": "目标用户", "roleName": "目标角色", "policyArn": "策略 ARN",
              "recoveryWindowInDays": "删除恢复期（天）", "status": "状态", "functionName": "函数名",
              "dBInstanceIdentifier": "数据库实例", "versionStage": "Secret 版本阶段"}
    leaves = []

    def visit(value, path=""):
        if len(leaves) >= 10:
            return
        if isinstance(value, dict):
            if set(value) == {"value"}:
                visit(value["value"], path)
            else:
                for key, child in value.items():
                    visit(child, (path + "." if path else "") + labels.get(key, key))
        elif isinstance(value, list):
            for index, child in enumerate(value):
                visit(child, f"{path}[{index}]")
        else:
            text_value = json.dumps(value, ensure_ascii=False) if not isinstance(value, str) else value
            leaves.append(f"{path}={text_value[:120]}{'…' if len(text_value) > 120 else ''}")
    visit(parameters)
    return "提交值：" + "；".join(leaves[:8]) + ("；更多参数见详情。" if len(leaves) > 8 else "。")


def normalize_event(event, lookup, zone):
    from event_rules import lookup_action, describe_operation
    from event_catalog import translate_event
    category, basis = classify_event(event)
    actor, identity = actor_info(event, lookup)
    occurred = parse_time(event.get("eventTime") or lookup.get("EventTime"))
    failed = bool(event.get("errorCode") or event.get("errorMessage"))
    partial = has_response_failure(event.get("responseElements"))
    result = "失败" if failed else "响应包含失败（可能部分失败）" if partial else "请求无报错"
    name = event.get("eventName", lookup.get("EventName", "未知 API"))
    action = lookup_action(event)
    operation = describe_operation(event) if category is not None else {}
    translation = translate_event(event)
    translated = translation["translation_status"] != "untranslated"
    description = (translation["event_label"] if translated else
                   action["description"] if action else ACTION_TEXT.get(name, ("调用 " + name)))
    parameters = redact(event.get("requestParameters"))
    summary = parameter_summary(parameters)
    resources = resource_names(event, lookup)
    login_details = None
    if category == "登录信息" and action and action["kind"] == "credential_session":
        result = "临时凭据请求失败" if failed or partial else "临时凭据请求无报错"
        summary = description + "；身份会话请求，不代表控制台登录"
        login_details = {"kind": "credential_session", "result": result,
                         "note": "临时凭据或身份会话请求，不代表控制台登录成功"}
    elif category == "登录信息":
        response = event.get("responseElements") or {}
        status = str(response.get(name, "")).lower() if isinstance(response, dict) else ""
        statuses = {
            "ConsoleLogin": ("登录成功", "登录失败", "登录结果未提供"),
            "CheckMfa": ("MFA 检查通过", "MFA 检查失败", "MFA 检查结果未提供"),
            "GetSigninToken": ("登录令牌获取成功", "登录令牌获取失败", "登录令牌结果未提供"),
        }
        success_text, failure_text, unknown_text = statuses.get(name, ("登录流程成功", "登录流程失败", "登录流程结果未提供"))
        result = failure_text if failed or partial else success_text if status == "success" else unknown_text
        mfa = (event.get("additionalEventData") or {}).get("MFAUsed")
        login_details = {"result": result, "mfa_used": mfa}
        summary = "控制台登录" if name == "ConsoleLogin" else description
        if mfa is not None:
            summary += "；MFA：" + {"yes": "已使用", "no": "未使用"}.get(str(mfa).lower(), str(mfa))
        if resources == ["日志未提供可识别资源；请查看请求参数"]:
            resources = ["—"]
    if name.startswith("Put") and name not in ACTION_TEXT and not translated:
        description += "（创建或覆盖）"
    if failed or partial:
        description = "尝试：" + description
    return {"event_id": event.get("eventID") or lookup.get("EventId", ""),
            "time_local": occurred.astimezone(zone).isoformat(sep=" ", timespec="seconds"),
            "time_utc": occurred.isoformat(timespec="seconds"), "actor": actor, "identity": redact(identity),
            "account_id": event.get("recipientAccountId", ""), "region": event.get("awsRegion") or event.get("_query_region", ""),
            "source": event.get("eventSource", ""), "event_name": name, "category": category,
            "classification_basis": basis, "description": description, "resources": resources,
            "event_label": translation["event_label"], "translation_status": translation["translation_status"],
            "operation_kind": action["kind"] if action else "resource_change" if category in {"新增", "修改", "删除"} else "other",
            "api_description": operation.get("api_description", ""),
            "operation_reference": translation["operation_reference"] or (action["reference"] if action else operation.get("operation_reference", "")),
            "parameters": parameters, "parameter_summary": summary, "login_details": login_details,
            "response": redact(event.get("responseElements")),
            "result": result, "failed": failed or partial, "error_code": event.get("errorCode", ""),
            "error_message": redact(event.get("errorMessage", "")), "source_ip": event.get("sourceIPAddress", ""),
            "user_agent": redact(event.get("userAgent", "")), "event_type": event.get("eventType", ""),
            "details_note": "请求参数是提交值；日志可能省略字段，未采集修改前快照，不推断旧值。"}


class Pacer:
    def __init__(self, interval=0.6):
        self.interval, self.last = interval, None

    def __call__(self):
        if self.last is not None:
            time.sleep(max(0, self.interval - (time.monotonic() - self.last)))
        self.last = time.monotonic()


def collect_region(client, region, start, end, pace=None):
    pace = pace or Pacer()
    events, errors = [], []
    stats = {"region": region, "queries": {}, "fetched": 0, "outside_window": 0}
    queries = (("write", "ReadOnly", "false"), ("secrets", "EventSource", "secretsmanager.amazonaws.com"))
    for label, key, value in queries:
        pages, token, previous_tokens = 0, None, set()
        count = 0
        try:
            while True:
                kwargs = {"StartTime": start, "EndTime": end, "MaxResults": 50,
                          "LookupAttributes": [{"AttributeKey": key, "AttributeValue": value}]}
                if token:
                    kwargs["NextToken"] = token
                pace()
                page = client.lookup_events(**kwargs)
                pages += 1
                for item in page.get("Events", []):
                    count += 1
                    try:
                        event = json.loads(item["CloudTrailEvent"])
                        if not isinstance(event, dict):
                            raise ValueError("CloudTrailEvent 必须为对象")
                        occurred = parse_time(event.get("eventTime") or item.get("EventTime"))
                        if not start <= occurred < end:
                            stats["outside_window"] += 1
                            continue
                        if not (event.get("eventID") or item.get("EventId")):
                            raise ValueError("事件缺少 EventID")
                        event["_lookup"] = {k: v for k, v in item.items() if k != "CloudTrailEvent"}
                        event["_query_region"] = region
                        event["_matched_write_query"] = label == "write"
                        events.append(event)
                    except (ValueError, TypeError, KeyError) as exc:
                        errors.append(f"{region}/{label}: 第 {pages} 页事件无法解析（{redact(str(exc))}）")
                token = page.get("NextToken")
                if not token:
                    break
                if token in previous_tokens:
                    raise ValueError("API 返回重复分页 token，已停止以避免死循环")
                previous_tokens.add(token)
            stats["queries"][label] = {"pages": pages, "fetched": count, "complete": True}
        except Exception as exc:
            errors.append(f"{region}/{label}: {type(exc).__name__}: {redact(str(exc))}")
            stats["queries"][label] = {"pages": pages, "fetched": count, "complete": False}
        stats["fetched"] += count
    return events, errors, stats


def build_report(events, *, audit_date, start, end, account_id="unknown", regions=None,
                 errors=None, region_stats=None, warnings=None):
    """去重、过滤普通查看、分类并生成元数据与事件明细（身份汇总由汇总端计算）。"""
    rows, seen = [], set()
    ignored, duplicates, outside = 0, 0, 0
    errors = list(errors or [])
    warnings = list(warnings or [])
    for event in events:
        lookup = event.get("_lookup") or {}
        try:
            occurred = parse_time(event.get("eventTime") or lookup.get("EventTime"))
            if not start <= occurred < end:
                outside += 1
                continue
            eid = event.get("eventID") or lookup.get("EventId")
            dedup = (event.get("recipientAccountId", account_id), eid) if eid else hashlib.sha256(json.dumps(event, sort_keys=True, default=str).encode()).hexdigest()
            if dedup in seen:
                duplicates += 1
                continue
            seen.add(dedup)
            row = normalize_event(event, lookup, BEIJING)
            if row["category"] is None:
                ignored += 1
            else:
                rows.append(row)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            errors.append(f"输入事件无法解析：{type(exc).__name__}: {redact(str(exc))}")
    rows.sort(key=lambda row: (row["time_utc"], row["actor"], row["event_id"]))
    if end > datetime.now(UTC) - timedelta(minutes=30):
        warnings.append("查询结束时间距离现在不足 30 分钟，CloudTrail 事件可能尚未全部到达；请稍后重跑。")
    if "us-east-1" not in (regions or []) and not any(r.startswith(("cn-", "us-gov-")) for r in (regions or [])):
        warnings.append("未覆盖 us-east-1，可能遗漏 IAM 等全局服务事件；固定区域报告不能视为全账号审计。")
    counts = Counter(row["category"] for row in rows)
    hours = (end - start).total_seconds() / 3600
    period_label = (f"北京时间前一天{start.astimezone(BEIJING):%H:%M}至报表日"
                    f"{end.astimezone(BEIJING):%H:%M}（{hours:g}小时）")
    return {"metadata": {"audit_date": audit_date, "timezone": "Asia/Shanghai", "account_id": account_id,
            "window_mode": "configured_daily", "period_label": period_label, "window_hours": hours,
            "window_start_local": start.astimezone(BEIJING).isoformat(sep=" ", timespec="seconds"),
            "window_end_local_exclusive": end.astimezone(BEIJING).isoformat(sep=" ", timespec="seconds"),
            "window_start_utc": start.isoformat(), "window_end_utc_exclusive": end.isoformat(),
            "generated_at": datetime.now(UTC).astimezone(BEIJING).isoformat(timespec="seconds"),
            "data_mode": "AWS CloudTrail LookupEvents（Lambda 采集）",
            "complete": not errors, "scope": "单账号、所列区域的 CloudTrail 管理事件；不包含数据事件",
            "regions": regions or [], "errors": errors, "warnings": warnings,
            "region_stats": region_stats or [], "input_records": len(events), "ignored_read_events": ignored,
            "duplicates_removed": duplicates, "outside_window": outside, "total": len(rows),
            "failed_or_partial": sum(row["failed"] for row in rows),
            "counts": {category: counts[category] for category in CATEGORIES},
            "count_note": "按独立 CloudTrail EventID 计数，不等于人工操作次数；批量 Secret 读取可能产生多个事件。"},
            "events": rows}

