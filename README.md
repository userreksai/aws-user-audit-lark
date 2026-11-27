# aws-user-audit-lark：AWS 多账号操作审计（Lambda 采集 → Lark 表格中转 → 服务器汇总发信）

```
账号A Lambda ──写入──▶ Lark 电子表格 工作表 01 ┐
账号B Lambda ──写入──▶ Lark 电子表格 工作表 02 ├─▶ 汇总程序（本服务器，无 AWS 凭据）
账号C Lambda ──写入──▶ Lark 电子表格 工作表 03 ┘     每账号一份 PDF → 合并一封邮件
```

- **`lambda/` 采集端**：每个 AWS 账号部署一个 Lambda，用执行角色读取本账号 CloudTrail 管理事件，分类、去重、脱敏后整表覆盖写入自己的工作表（环境变量 `LARK_SHEET_TITLE`）。
- **`summary/` 汇总端**：运行在审计平台服务器上，读取配置 `LARK_SHEETS` 列出的工作表，每个账号生成一份 PDF，所有 PDF 合并为**一封邮件由本服务器发送**。不需要任何 AWS 凭据。
- **统计窗口**（北京时间，结束时刻不含）：前一天 10:00 ≤ 事件时间 < 当天 10:00。例如报表日 2026-11-27 统计 `2026-11-26 10:00:00 至 2026-11-27 10:00:00`。
- **表格只保存当日数据**：Lambda 每次运行都整表覆盖。历史数据由汇总端保存在 `reports/<账号ID>/<报表日>/`（`report.json` 和 PDF）。

## 目录

```
lambda/                       Lambda 采集端（打包上传）
  lambda_function.py            入口 lambda_function.lambda_handler
  cloudtrail_collector.py       CloudTrail 查询、分类、身份识别、脱敏
  event_rules.py                按服务/API 精确匹配的审核规则
  event_catalog.py              离线中文事件词典查询
  aws-event-translations.json   离线中文事件词典
  build_lambda.py               生成 dist/aws-user-audit-lark-lambda.zip
  iam-policy-lambda.json        Lambda 执行角色所需权限
summary/                      汇总端（部署到服务器）
  summary.py                    入口：读表 → PDF → 邮件
  run_scheduled.py              定时任务入口
  settings.py / settings_jsonc.py  配置读取（JSONC）
  identity_summary.py           按 IAM 用户/角色汇总
  resource_summary.py           邮件正文七类资源统计
  pdf_report.py                 每账号 PDF
  mail_content.py               邮件正文（纯文本 + HTML 表格）
  mail_delivery.py              投递记录、每日自动额度、防重复发送
  smtp_sender.py                SMTP 发送（ssl / starttls）
  config.example.json           配置模板
  deploy/                       systemd service / timer
两端共用（每端各一份相同副本，tests 会校验一致）：
  sheet_format.py               工作表数据格式
  lark_sheets.py                Lark 电子表格 API 客户端
  report_window.py              北京时间统计窗口
tests/test_lark_pipeline.py   离线联动测试
```

## 工作表格式（两端约定）

| 行 | 内容 |
| --- | --- |
| 第 1 行 | A1=`AUDIT_META`；B1=元数据 JSON（账号、标签、报表日、窗口、是否完整、错误、分类计数、事件条数、写入状态）；C1=人工可读状态 |
| 第 2 行 | 列标题 |
| 第 3 行起 | 每行一个事件，包含用户的全部操作信息 |

事件列：事件ID、操作时间(北京)、操作时间(UTC)、区域、操作者、身份类型、身份详情、服务、API、事件类型、分类、分类依据、操作类型、操作说明、中文事件、翻译状态、官方说明链接、AWS API 说明、请求结果、失败、错误码、错误信息、参数摘要、请求参数(脱敏)、响应字段(脱敏)、资源、登录信息、来源IP、UserAgent。

- **脱敏**：请求参数和响应字段中的密码、密钥、Token、环境变量等敏感字段，在 Lambda 端就替换成 `[REDACTED]`，再写入表格。
- **超长内容**：单个参数或响应单元格最多保存 4 万字，超出部分截断并注明。完整内容可按“事件ID”到 CloudTrail 查询。
- **两端如何联动校验**：
  - Lambda 先把状态标为“写入中”，写完并回读核对行数后，再标为“写入完成”。
  - 汇总端只接受“写入完成”且报表日、窗口与目标一致的工作表，并核对行数、分类计数、失败数和事件ID唯一。
  - 以下情况，该账号在 PDF、邮件标题和正文中都标记**不完整**，不会当成 0 次操作：工作表缺失、没按时写入、写入中断、被手工改动、Lambda 采集报错。
- 请不要手工修改工作表内容。

---

## 一、Lark 准备（一次性）

1. 自建应用开通权限 `sheets:spreadsheet`，并**发布版本**。
2. 在电子表格右上角「…」→「更多」→「添加文档应用」，把应用加成**可编辑**。
3. 记下电子表格 token，也就是链接 `/sheets/` 后面那一段。
4. 工作表 01、02 等可以不手动新建，Lambda 第一次写入时会自动创建。

## 二、Lambda 采集端（每个账号一个）

**1. 打包**

```powershell
cd C:\Users\admin\Desktop\claude\aws-user-audit-lark
py -3 lambda\build_lambda.py        # 生成 dist\aws-user-audit-lark-lambda.zip
```

**2. 创建函数**

- 运行时选 **Python 3.12**，处理程序填 `lambda_function.lambda_handler`。
- 在「代码」→「上传自」→「.zip 文件」上传上面生成的 zip。
- 在「配置」→「常规配置」把超时设为 **15 分钟**，内存设为 **512 MB**。
- 执行角色加上 `lambda/iam-policy-lambda.json` 里的权限：`cloudtrail:LookupEvents`、`ec2:DescribeRegions`、日志写入。
- 如果函数绑定了 VPC，子网需要能经 NAT 访问公网（`open.larksuite.com`）。

**3. 环境变量**

| 变量 | 必填 | 示例 | 说明 |
| --- | --- | --- | --- |
| `LARK_APP_ID` | 是 | `cli_ab8d70f55178df0a` | |
| `LARK_APP_SECRET` | 是 | | 建议启用 KMS 加密 |
| `LARK_SPREADSHEET_TOKEN` | 是 | `ICCKsRdaJhCzMItd25plkoBMgNe` | |
| `LARK_SHEET_TITLE` | 是 | `01` | 另一个 Lambda 填 `02`，依此类推；要与汇总端 `LARK_SHEETS` 对应 |
| `ACCOUNT_ID` | 是 | `123456789012` | 运行时用 STS 核对，避免写错工作表 |
| `ACCOUNT_TAG` | 否 | `prod-支付` | 邮件中显示为 `prod-支付-123456789012` |
| `ACCOUNT_NAME` | 否 | | 默认与账号 ID 相同 |
| `REGIONS` | 否 | `all` | `all` 表示所有已启用区域加上 us-east-1，也可以填逗号分隔的区域 |
| `REPORT_START_TIME` / `REPORT_END_TIME` | 否 | `10:00` / `10:00` | 必须与汇总端一致 |
| `REGION_CONCURRENCY` | 否 | `4` | 同时查询的区域数量 |
| `LARK_OPEN_DOMAIN` | 否 | `https://open.larksuite.com` | 国内飞书填 `https://open.feishu.cn` |

**4. 测试**

测试事件用 `{}`，会采集最近一个已结束的窗口；补跑指定日期用 `{"date": "2026-11-27"}`。成功时返回：

```json
{"ok": true, "account_id": "123456789012", "sheet": "01", "audit_date": "2026-11-27", "events": 35, "complete": true, "errors": 0}
```

`ok: false` 表示部分区域采集出错。数据和错误信息仍会写入表格，汇总时该账号标记为不完整。

**5. 每天定时运行**

在 EventBridge Scheduler 创建一个计划：类型选「基于 cron」，时区选 `Asia/Shanghai`，表达式 `cron(5 10 * * ? *)`（每天北京时间 10:05），目标选这个 Lambda。如果有多个 Lambda，建议启动时间错开几分钟，例如 10:05、10:08、10:11。

## 三、汇总端（本服务器）

```bash
sudo apt update && sudo apt install -y git python3-venv fonts-wqy-zenhei
sudo git clone https://github.com/userreksai/aws-user-audit-lark.git /opt/aws-user-audit-lark-src
sudo mkdir -p /usr/local/aws-user-audit-lark
sudo cp -r /opt/aws-user-audit-lark-src/summary/. /usr/local/aws-user-audit-lark/
cd /usr/local/aws-user-audit-lark
sudo python3 -m venv .venv
sudo .venv/bin/python -m pip install -r requirements.txt
sudo cp config.example.json config.json && sudo chmod 600 config.json
sudo nano config.json     # 填写 LARK_*、LARK_SHEETS、SMTP_*、MAIL_*
```

```bash
P=/usr/local/aws-user-audit-lark/.venv/bin/python
sudo $P summary.py --config config.json --check-config                        # 只校验配置
sudo $P summary.py --config config.json --check-lark --date 2026-11-27        # 只读查看各工作表状态
sudo $P summary.py --config config.json --date 2026-11-27                     # 生成 PDF，不发邮件
sudo $P summary.py --config config.json --date 2026-11-27 --send-mail         # 生成并发送邮件
```

**定时任务**：每天北京时间 10:30 执行，要晚于所有 Lambda 写完的时间。

```bash
sudo cp deploy/aws-user-audit-lark.service deploy/aws-user-audit-lark.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now aws-user-audit-lark.timer
systemctl list-timers aws-user-audit-lark.timer
journalctl -u aws-user-audit-lark.service -n 100 --no-pager
```

**邮件规则**：

- 定时任务（`--automatic-mail`）每个北京时间自然日最多自动发送一封。同一报表已经发送成功，或投递结果不确定时，不会重复发送；核实后可以用 `--send-mail --force-resend` 手动重发。
- 邮件标题为 `AWS账号操作审计日报 2026-11-27`，有账号数据不完整时标题后加 `[不完整]`。
- 邮件正文包括查询范围、账号列表，以及每个账号按用户统计的七类资源表（安全组、负载均衡、弹性IP、VPC、路由表、EC2、RDS）。附件是每个账号一份 PDF。

**返回码**：0 完成；1 配置或启动失败；2 有账号数据不完整；3 邮件发送失败或投递结果不确定；5 PDF 生成失败。

## 本地测试

```bash
python3 -m unittest discover -s tests -v
```

测试不会访问 AWS、Lark 或 SMTP。
