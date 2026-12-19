# feishu-bot-sdk-lite

> **飞书 / 钉钉 / 企业微信零依赖签名机器人网关 SDK**  
> 纯 Python 3.10+ 标准库 · 零外部依赖 · MIT License (2026 苏炜炜)

`feishu-bot-sdk-lite` 将多平台 Webhook 机器人网关最容易踩坑的四件事收敛为一套小巧、可复用的零依赖 Python 包 (`botkit/`)：

1. **精确签名与防重放**（[`botkit/signers.py`](botkit/signers.py)）：覆盖飞书自定义机器人 v2、飞书事件订阅回调 v2 (`X-Lark-Signature`)、钉钉自定义机器人、企业微信增强 / 通用 HMAC Webhook；全部使用 `hmac.compare_digest` 常量时间比较、严格时间戳偏移校验与线程安全 `ReplayWindowCache`。
2. **统一卡片 DSL 与出站 PII 脱敏**（[`botkit/cards.py`](botkit/cards.py)）：一份 `AlertCard` / `ReportCard` / `ApprovalCard` 声明编译为飞书 Interactive Card、钉钉 ActionCard/Markdown、企业微信 TemplateCard/Markdown，支持出站前自动脱敏手机号、身份证号、银行卡号、邮箱、Bearer/Token 密钥及可选 IPv4。
3. **SQLite WAL 持久化 Outbox 网关**（[`botkit/dispatcher.py`](botkit/dispatcher.py)）：内置幂等键去重、指数退避重试、分平台熔断器（`closed` / `open` / `half_open`）、死信队列（DLQ）与手动回放，区分 HTTP 状态码与平台业务码（如飞书 `code`、钉钉/企微 `errcode`），并提供本地回环模拟接收端 `FlakyMultiPlatformMock`。
4. **CLI 与零 CDN 实时调试 UI**（[`botkit/cli.py`](botkit/cli.py)、[`botkit/preview.py`](botkit/preview.py)）：提供 `demo`、`verify-sig`、`serve` 三个子命令；单文件 HTML 预览与签名调试台零外部资源依赖，内置 `assert_zero_cdn()` 校验并对全部动态内容执行 HTML/Script 双重转义。

## 架构总览

```mermaid
flowchart LR
    A["AlertCard / ReportCard / ApprovalCard"] --> B["compile_card() + scrub_payload()"]
    B --> C["OutboxDispatcher (SQLite WAL)"]
    C --> D{"CircuitBreaker\nclosed / open / half_open"}
    D -->|allow| E["sign_request()\nfresh ts & nonce"]
    E --> F["FlakyMultiPlatformMock\n127.0.0.1 HTTP"]
    F -->|200 code/errcode=0| G["sent"]
    F -->|5xx / 429 / 瞬态码| H["指数退避重试"]
    H -->|超限或 4xx / 验签失败| I["DLQ 死信队列"]
    I -->|replay_dlq(reset_circuit=True)| C
```

## 签名规范对照（诚实边界说明）

| 平台标识 | 签名位置 | 时间戳单位 | 精确算法 | 防重放键 |
| :--- | :--- | :--- | :--- | :--- |
| `feishu-bot`（飞书自定义机器人 v2） | JSON body `timestamp` + `sign` | 秒 | `key = f"{ts}\n{secret}"`, `msg = b""`, `Base64(HMAC-SHA256)` | `ts:sign:sha256(body)[:16]`（允许同秒不同正文通过，拦截完全相同重放） |
| `feishu-event`（飞书事件回调 v2） | `X-Lark-Request-Timestamp` / `X-Lark-Request-Nonce` / `X-Lark-Signature` | 秒 | `SHA-256(f"{ts}{nonce}{encrypt_key}" + raw_body).hexdigest()`（官方规范为 SHA-256 十六进制摘要） | `feishu-event:{nonce}` |
| `dingtalk`（钉钉自定义机器人） | Query `?timestamp=...&sign=...` | 毫秒 | `key = secret`, `msg = f"{ts_ms}\n{secret}"`, `quote_plus(Base64(HMAC-SHA256))` | `ts_ms:sign_raw:sha256(body)[:16]` |
| `wecom`（企微增强 / 通用 HMAC） | `X-Timestamp` / `X-Nonce` / `X-Signature` | 秒 | `key = secret`, `msg = f"{ts}.{nonce}." + raw_body`, `HMAC-SHA256.hexdigest()` | `wecom:{nonce}` |

> **诚实说明**：企业微信官方群机器人 Webhook 原生仅通过 URL 参数 `?key=` 鉴权，不包含请求体 HMAC 头。`WeComHmacSigner`（别名 `GenericHmacSigner`）在网关到下游接收端之间叠加标准 HMAC-SHA256 与 Nonce 防重放协议，不冒充企微原生协议头。

## 安全与可靠性特性

- **常量时间比较**：所有签名校验均使用 `hmac.compare_digest`。
- **严格时钟偏移**：默认 `max_skew_seconds=300`（可在 API 与 CLI 中配置），同时拒绝未来偏移与非法小数/负值时间戳。
- **有界防重放缓存**：`ReplayWindowCache` 基于 `OrderedDict` + `threading.Lock`，支持 TTL 自动淘汰与 `max_entries` 上限保护。
- **动作 URL 白名单**：`CardAction` / `ApprovalCard` 与 `OutboxDispatcher` 仅放行 `http://` 与 `https://`，拒绝 `javascript:`、`data:`、`vbscript:` 等危险协议。
- **日志脱敏**：SQLite `delivery_attempts` 审计表仅持久化密钥指纹 `sha256:<8位十六进制>`，绝不记录原始 Secret。
- **零 CDN 与防 XSS**：预览 HTML 内置 `assert_zero_cdn()` 拦截外部 `<script>`/`<link>`/`<img>`/`@import`/`url()`；服务端渲染使用 `html.escape(..., quote=True)`，内联 JSON 额外转义 `<`、`>`、`&`、`\u2028`、`\u2029`，前端渲染仅使用 `textContent`。

## 快速上手

需要 **Python 3.10+**，无需安装任何第三方依赖：

```bash
# 运行全部单元测试（兼容 unittest 与 pytest）
python -m unittest discover -s tests -p "test_*.py" -v

# 运行端到端回环演示（含三平台投递、幂等去重、503 抖动恢复、熔断器、DLQ 回放与 11 项安全探针）
python -m botkit demo --redact-pii --out demo_out

# 离线验签 CLI（推荐使用 --secret-env 避免密钥出现在命令行历史中）
python -m botkit verify-sig \
  --platform wecom \
  --secret-env BOT_WEBHOOK_SECRET \
  --timestamp 1700000000 \
  --nonce wc-nonce-01 \
  --signature <hex> \
  --body '{"msgtype":"text"}'

# 启动零 CDN 实时卡片预览与签名调试台（默认 http://127.0.0.1:8787/）
python -m botkit serve --host 127.0.0.1 --port 8787
```

也可直接以可编辑包方式安装（仍为零运行时依赖）：

```bash
pip install --no-build-isolation --no-deps -e .
botkit demo --redact-pii
```

## 代码示例

```python
from botkit import (
    AlertCard,
    CardAction,
    CardField,
    FlakyMultiPlatformMock,
    OutboxDispatcher,
    compile_all,
)

card = AlertCard(
    title="支付网关 P99 延迟突增",
    summary="请联系 13800138000 或 alice.ops@example.com 处理。",
    severity="critical",
    service="checkout-api",
    fields=(CardField("P99 延迟", "1,420 ms"),),
    actions=(CardAction("监控面板", "https://monitor.example.internal/checkout", style="primary"),),
)

# 一份 DSL 编译三端 Schema，并在出站前自动脱敏 PII
payloads = compile_all(card, redact_pii=True)

secrets = {
    "feishu-bot": "demo-feishu-bot-signing-key",
    "dingtalk": "demo-dingtalk-signing-key",
    "wecom": "demo-wecom-hmac-signing-key",
}
with FlakyMultiPlatformMock(secrets=secrets) as mock:
    mock.fail_next("dingtalk", count=2, status=503)
    with OutboxDispatcher(":memory:", secrets=secrets, base_backoff_seconds=0.02) as dispatcher:
        for plat in ("feishu-bot", "dingtalk", "wecom"):
            dispatcher.enqueue(plat, mock.url_for(plat), card, redact_pii=True)
        summary = dispatcher.drain()
        print(summary.to_dict())
```

## 实测结果（Windows / Python 3.11.5）

- **测试套件**：`PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -p "test_*.py" -v` -> **14/14 OK** (`2.794s`，兼容 `pytest`)。
- **`python -m botkit demo --redact-pii` 实测汇总**（`rc=0`）：
  - `journal_mode`: `wal`
  - PII 出站脱敏拦截：`cn_phone: 6`、`email: 6`、`cn_id: 3`、`secret_kv: 3`（合计 **18** 处敏感字段）
  - 幂等去重拦截：`deduplicated_count: 1`
  - 阶段一（3 卡片 × 3 平台 + 钉钉连续 2 次注入 503）：`processed=11, sent=9, retried=2, skipped_circuit_open=1, dlq=0`
  - 阶段二（企微持续 503 故障）：熔断器进入 `open`，`dlq_before_replay=1`；故障恢复后 `replay_dlq(reset_circuit=True)` -> `dlq_replayed=1`，最终 `sent=10, dlq=0, pending=0, total_attempts=14`，全部熔断器恢复 `closed`
  - 阶段三（11 项实时 HTTP 安全探针）：`11/11 PASS`（含三端合法投递、`feishu-bot` / `dingtalk` / `wecom` 签名篡改、`feishu-event` 正文篡改、两平台时钟偏移、两平台 Nonce 重放拒绝；`mock_accepted_count=13, mock_rejected_count=12`）

## 目录结构

```text
feishu-bot-sdk-lite/
├── .github/workflows/ci.yml   # Python 3.10/3.11/3.12 CI（语法检查 + unittest + demo + zero-CDN 校验）
├── .gitignore
├── LICENSE                    # MIT 2026 苏炜炜
├── pyproject.toml             # 零运行时依赖 + botkit CLI 入口
├── README.md
├── botkit/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cards.py               # Card DSL、三端编译器、Schema 校验与 PII 脱敏
│   ├── cli.py                 # demo / verify-sig / serve
│   ├── dispatcher.py          # SQLite WAL Outbox、熔断器、DLQ 回放与回环模拟接收端
│   ├── preview.py             # 零 CDN 单文件 HTML 预览与签名调试台
│   └── signers.py             # 三平台四规范签名/验签、Skew 校验与 ReplayWindowCache
└── tests/
    └── test_botkit.py         # 14 项 unittest / pytest 兼容测试
```

## 许可证

本项目采用 [MIT License](LICENSE)（Copyright © 2026 苏炜炜）。
