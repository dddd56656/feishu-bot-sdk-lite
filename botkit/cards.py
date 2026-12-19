"""Declarative interactive card DSL, PII masking, and native schema compilers.

Compiles unified `AlertCard`, `ReportCard`, and `ApprovalCard` specifications
into native JSON payloads for:
- Feishu Interactive Card (`msg_type="interactive"`)
- DingTalk ActionCard / Markdown (`msgtype="actionCard" | "markdown"`)
- WeCom TemplateCard / Markdown (`msgtype="template_card" | "markdown"`)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Literal, Mapping
from urllib.parse import urlsplit

Severity = Literal["info", "warning", "critical", "success"]
TargetPlatform = Literal["feishu", "dingtalk", "wecom"]

_ALLOWED_URL_SCHEMES = {"http", "https"}

# Compiled PII & credential scrubbing patterns (ordered specific -> general).
_RE_BEARER = re.compile(r"(?i)(?<![A-Za-z0-9_])(Bearer\s+)[A-Za-z0-9._\-~+/=]{8,}")
_RE_KV_SECRET = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(api[_-]?key|access[_-]?token|auth[_-]?token|token|password|passwd|secret|client[_-]?secret)"
    r"(\s*[:=]\s*['\"]?)([^\s'\",;}{。，；！？、）)\]]{4,})"
)
_RE_CN_ID = re.compile(
    r"(?<!\d)(\d{6})(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}([\dXx])(?!\d)"
)
_RE_BANK_CARD = re.compile(r"(?<!\d)(\d{4})\d{8,11}(\d{4})(?!\d)")
_RE_CN_PHONE = re.compile(r"(?<!\d)(1[3-9]\d)\d{4}(\d{4})(?!\d)")
_RE_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9.-])"
)
_RE_IPV4 = re.compile(
    r"(?<![\d.])((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){2})(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"
)

_SEVERITY_LABELS: dict[str, str] = {
    "critical": "严重",
    "warning": "告警",
    "info": "信息",
    "success": "正常",
}

_FEISHU_HEADER_COLOR: dict[str, str] = {
    "critical": "red",
    "warning": "orange",
    "info": "blue",
    "success": "green",
}


def validate_action_url(url: str) -> str:
    """Validate that an outbound card button URL uses HTTP(S) only."""
    cleaned = url.strip()
    if not cleaned:
        return ""
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in _ALLOWED_URL_SCHEMES or not parsed.netloc:
        raise ValueError(f"Unsafe or invalid action URL scheme: {url!r}")
    return cleaned


def mask_pii(
    text: str,
    *,
    mask_ips: bool = False,
    stats: dict[str, int] | None = None,
) -> str:
    """Redact common PII and inline credential patterns from text."""
    if not text:
        return text

    def _bump(key: str, count: int) -> None:
        if stats is not None and count > 0:
            stats[key] = stats.get(key, 0) + count

    out, n = _RE_BEARER.subn(lambda m: f"{m.group(1)}***REDACTED***", text)
    _bump("bearer", n)

    out, n = _RE_KV_SECRET.subn(lambda m: f"{m.group(1)}{m.group(2)}***REDACTED***", out)
    _bump("secret_kv", n)

    out, n = _RE_CN_ID.subn(lambda m: f"{m.group(1)}***********{m.group(2)}", out)
    _bump("cn_id", n)

    out, n = _RE_BANK_CARD.subn(lambda m: f"{m.group(1)}********{m.group(2)}", out)
    _bump("bank_card", n)

    out, n = _RE_CN_PHONE.subn(lambda m: f"{m.group(1)}****{m.group(2)}", out)
    _bump("cn_phone", n)

    out, n = _RE_EMAIL.subn(lambda m: f"{m.group(1)}***@{m.group(2)}", out)
    _bump("email", n)

    if mask_ips:
        out, n = _RE_IPV4.subn(lambda m: f"{m.group(1)}*.*", out)
        _bump("ipv4", n)

    return out


def scrub_payload(obj: Any, *, mask_ips: bool = False) -> tuple[Any, dict[str, int]]:
    """Deep-copy and mask PII across nested JSON-like dicts, lists, and strings.

    Note: URLs under `url`, `actionURL`, and `card_action` are preserved unless
    they contain inline query secrets (`token=...`, `api_key=...`).
    """
    stats: dict[str, int] = {}

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            return mask_pii(node, mask_ips=mask_ips, stats=stats)
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, tuple):
            return [_walk(item) for item in node]
        if isinstance(node, Mapping):
            return {str(k): _walk(v) for k, v in node.items()}
        return node

    return _walk(obj), stats


@dataclass(frozen=True)
class CardField:
    """Single key-value metadata or KPI field."""

    label: str
    value: str
    short: bool = True


@dataclass(frozen=True)
class CardAction:
    """Interactive button or link action attached to a card."""

    label: str
    url: str = ""
    style: Literal["default", "primary", "danger"] = "default"
    value: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.label.strip():
            raise ValueError("CardAction.label must be non-empty")
        if self.url:
            object.__setattr__(self, "url", validate_action_url(self.url))
        if self.style not in {"default", "primary", "danger"}:
            raise ValueError(f"Unsupported CardAction.style: {self.style!r}")


@dataclass(frozen=True)
class AlertCard:
    """Unified incident / monitoring alert card specification."""

    title: str
    summary: str
    severity: Severity = "warning"
    source: str = ""
    service: str = ""
    fields: tuple[CardField, ...] = ()
    actions: tuple[CardAction, ...] = ()
    timestamp: str = ""
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReportCard:
    """Unified periodic summary / KPI report card specification."""

    title: str
    summary: str
    period: str = ""
    metrics: tuple[CardField, ...] = ()
    highlights: tuple[str, ...] = ()
    actions: tuple[CardAction, ...] = ()
    timestamp: str = ""
    status: Severity = "info"


@dataclass(frozen=True)
class ApprovalCard:
    """Unified human-in-the-loop approval request card specification."""

    title: str
    summary: str
    requester: str = ""
    approval_id: str = ""
    details: tuple[CardField, ...] = ()
    approve_label: str = "批准"
    reject_label: str = "拒绝"
    approve_url: str = ""
    reject_url: str = ""
    callback_data: dict[str, str] = field(default_factory=dict)
    expires_at: str = ""
    timestamp: str = ""
    severity: Severity = "warning"

    def __post_init__(self) -> None:
        if self.approve_url:
            object.__setattr__(self, "approve_url", validate_action_url(self.approve_url))
        if self.reject_url:
            object.__setattr__(self, "reject_url", validate_action_url(self.reject_url))


CardSpec = AlertCard | ReportCard | ApprovalCard


def _card_severity(card: CardSpec) -> Severity:
    if isinstance(card, ReportCard):
        return card.status
    return card.severity


def _card_fields(card: CardSpec) -> list[CardField]:
    if isinstance(card, AlertCard):
        items = list(card.fields)
        if card.service:
            items.insert(0, CardField("服务", card.service))
        return items
    if isinstance(card, ReportCard):
        items = list(card.metrics)
        if card.period:
            items.insert(0, CardField("周期", card.period))
        return items
    items = list(card.details)
    if card.requester:
        items.insert(0, CardField("申请人", card.requester))
    if card.approval_id:
        items.insert(0, CardField("审批单号", card.approval_id))
    return items


def _card_actions(card: CardSpec) -> list[CardAction]:
    if isinstance(card, ApprovalCard):
        base_cb = dict(card.callback_data)
        if card.approval_id:
            base_cb.setdefault("approval_id", card.approval_id)
        return [
            CardAction(
                label=card.approve_label,
                url=card.approve_url,
                style="primary",
                value={**base_cb, "decision": "approve"},
            ),
            CardAction(
                label=card.reject_label,
                url=card.reject_url,
                style="danger",
                value={**base_cb, "decision": "reject"},
            ),
        ]
    return list(card.actions)


def _card_note(card: CardSpec) -> str:
    parts: list[str] = []
    if isinstance(card, AlertCard):
        if card.source:
            parts.append(f"来源: {card.source}")
        if card.tags:
            parts.append("标签: " + " / ".join(card.tags))
    elif isinstance(card, ApprovalCard):
        if card.expires_at:
            parts.append(f"截止: {card.expires_at}")
    if card.timestamp:
        parts.append(card.timestamp)
    return " · ".join(parts)


def _render_markdown(card: CardSpec) -> str:
    sev = _card_severity(card)
    badge = _SEVERITY_LABELS.get(sev, sev)
    lines = [f"### [{badge}] {card.title}", "", card.summary]

    fields = _card_fields(card)
    if fields:
        lines.append("")
        for item in fields:
            lines.append(f"- **{item.label}**：{item.value}")

    if isinstance(card, ReportCard) and card.highlights:
        lines.append("")
        lines.append("**要点**")
        for bullet in card.highlights:
            lines.append(f"- {bullet}")

    note = _card_note(card)
    if note:
        lines.extend(["", f"> {note}"])

    return "\n".join(lines)


def _compile_feishu(card: CardSpec) -> dict[str, Any]:
    sev = _card_severity(card)
    badge = _SEVERITY_LABELS.get(sev, sev)
    elements: list[dict[str, Any]] = [
        {
            "tag": "div",
            "text": {
                "tag": "lark_md",
                "content": f"**[{badge}]** {card.summary}",
            },
        }
    ]

    fields = _card_fields(card)
    if fields:
        elements.append(
            {
                "tag": "div",
                "fields": [
                    {
                        "is_short": item.short,
                        "text": {
                            "tag": "lark_md",
                            "content": f"**{item.label}**\n{item.value}",
                        },
                    }
                    for item in fields
                ],
            }
        )

    if isinstance(card, ReportCard) and card.highlights:
        elements.append(
            {
                "tag": "div",
                "text": {
                    "tag": "lark_md",
                    "content": "**要点**\n" + "\n".join(f"• {b}" for b in card.highlights),
                },
            }
        )

    actions = _card_actions(card)
    if actions:
        feishu_btns: list[dict[str, Any]] = []
        for action in actions:
            btn: dict[str, Any] = {
                "tag": "button",
                "text": {"tag": "plain_text", "content": action.label},
                "type": action.style,
            }
            if action.url:
                btn["url"] = action.url
            if action.value:
                btn["value"] = action.value
            feishu_btns.append(btn)
        elements.append({"tag": "action", "actions": feishu_btns})

    note = _card_note(card)
    if note:
        elements.append({"tag": "hr"})
        elements.append(
            {
                "tag": "note",
                "elements": [{"tag": "plain_text", "content": note}],
            }
        )

    return {
        "msg_type": "interactive",
        "card": {
            "config": {"wide_screen_mode": True, "enable_forward": True},
            "header": {
                "template": _FEISHU_HEADER_COLOR.get(sev, "blue"),
                "title": {"tag": "plain_text", "content": card.title},
            },
            "elements": elements,
        },
    }


def _compile_dingtalk(card: CardSpec, *, mode: str = "interactive") -> dict[str, Any]:
    md_text = _render_markdown(card)
    actions = _card_actions(card)
    if mode == "markdown" or (mode == "interactive" and not actions):
        return {
            "msgtype": "markdown",
            "markdown": {
                "title": card.title,
                "text": md_text,
            },
        }

    if mode not in {"interactive", "action_card"}:
        raise ValueError(f"Unsupported DingTalk mode: {mode!r}")

    btns = [
        {
            "title": action.label,
            "actionURL": action.url or "https://example.invalid/callback",
        }
        for action in actions
    ]
    if not btns:
        btns = [{"title": "查看详情", "actionURL": "https://example.invalid/details"}]

    return {
        "msgtype": "actionCard",
        "actionCard": {
            "title": card.title,
            "text": md_text,
            "btnOrientation": "1" if len(btns) == 2 else "0",
            "btns": btns,
        },
    }


def _compile_wecom(card: CardSpec, *, mode: str = "interactive") -> dict[str, Any]:
    if mode == "markdown":
        return {
            "msgtype": "markdown",
            "markdown": {"content": _render_markdown(card)},
        }
    if mode not in {"interactive", "template_card"}:
        raise ValueError(f"Unsupported WeCom mode: {mode!r}")

    sev = _card_severity(card)
    badge = _SEVERITY_LABELS.get(sev, sev)
    fields = _card_fields(card)[:6]  # WeCom horizontal_content_list caps at 6 items.
    actions = _card_actions(card)

    subtitle_desc = f"[{badge}]"
    if isinstance(card, AlertCard) and card.source:
        subtitle_desc = f"[{badge}] {card.source}"
    elif isinstance(card, ReportCard) and card.period:
        subtitle_desc = card.period
    elif isinstance(card, ApprovalCard) and card.expires_at:
        subtitle_desc = f"截止 {card.expires_at}"

    sub_text = card.summary
    if isinstance(card, ReportCard) and card.highlights:
        sub_text = f"{sub_text}\n" + "\n".join(f"• {h}" for h in card.highlights[:4])

    template_card: dict[str, Any] = {
        "main_title": {
            "title": card.title,
            "desc": subtitle_desc,
        },
        "sub_title_text": sub_text,
        "horizontal_content_list": [
            {"keyname": item.label, "value": item.value} for item in fields
        ],
    }

    if isinstance(card, ApprovalCard):
        template_card["card_type"] = "button_interaction"
        template_card["task_id"] = card.approval_id or "approval-task"
        template_card["button_list"] = [
            {
                "text": card.approve_label,
                "style": 1,
                "key": f"approve:{card.approval_id or 'default'}",
            },
            {
                "text": card.reject_label,
                "style": 3,
                "key": f"reject:{card.approval_id or 'default'}",
            },
        ]
        jump_list = [
            {"type": 1, "url": act.url, "title": act.label}
            for act in actions
            if act.url
        ]
        if jump_list:
            template_card["jump_list"] = jump_list[:3]
        return {"msgtype": "template_card", "template_card": template_card}

    template_card["card_type"] = "text_notice"
    if isinstance(card, ReportCard) and card.metrics:
        first = card.metrics[0]
        template_card["emphasis_content"] = {"title": first.value, "desc": first.label}
    else:
        template_card["emphasis_content"] = {"title": badge, "desc": _card_severity(card).upper()}

    jump_list = [
        {"type": 1, "url": act.url, "title": act.label}
        for act in actions
        if act.url
    ]
    if jump_list:
        template_card["jump_list"] = jump_list[:3]
        template_card["card_action"] = {"type": 1, "url": jump_list[0]["url"]}
    else:
        template_card["card_action"] = {"type": 1, "url": "https://example.invalid/details"}

    return {"msgtype": "template_card", "template_card": template_card}


def compile_card(
    card: CardSpec,
    platform: str,
    *,
    mode: str = "interactive",
    redact_pii: bool = False,
    mask_ips: bool = False,
) -> dict[str, Any]:
    """Compile a unified card spec into a target platform's native JSON payload."""
    key = platform.strip().lower()
    if key in {"feishu", "lark", "feishu-bot"}:
        payload = _compile_feishu(card)
    elif key in {"dingtalk", "ding"}:
        payload = _compile_dingtalk(card, mode=mode)
    elif key in {"wecom", "wechat-work"}:
        payload = _compile_wecom(card, mode=mode)
    else:
        raise ValueError(f"Unsupported card platform: {platform!r}")

    if redact_pii:
        payload, _ = scrub_payload(payload, mask_ips=mask_ips)
    return payload


def compile_all(
    card: CardSpec,
    *,
    redact_pii: bool = False,
    mask_ips: bool = False,
) -> dict[str, dict[str, Any]]:
    """Compile a card for all three supported platforms."""
    return {
        "feishu": compile_card(card, "feishu", redact_pii=redact_pii, mask_ips=mask_ips),
        "dingtalk": compile_card(card, "dingtalk", redact_pii=redact_pii, mask_ips=mask_ips),
        "wecom": compile_card(card, "wecom", redact_pii=redact_pii, mask_ips=mask_ips),
    }


def validate_compiled_schema(platform: str, payload: Mapping[str, Any]) -> list[str]:
    """Return schema violation messages for a compiled platform payload (empty if valid)."""
    errors: list[str] = []
    key = platform.strip().lower()
    if key in {"feishu", "lark", "feishu-bot"}:
        if payload.get("msg_type") != "interactive":
            errors.append("feishu: msg_type must be 'interactive'")
        card = payload.get("card")
        if not isinstance(card, Mapping):
            errors.append("feishu: missing card object")
            return errors
        header = card.get("header")
        if not isinstance(header, Mapping) or not isinstance(header.get("title"), Mapping):
            errors.append("feishu: card.header.title missing")
        if not isinstance(card.get("elements"), list) or not card["elements"]:
            errors.append("feishu: card.elements must be non-empty list")
        return errors

    if key in {"dingtalk", "ding"}:
        msgtype = payload.get("msgtype")
        if msgtype == "actionCard":
            ac = payload.get("actionCard")
            if not isinstance(ac, Mapping):
                errors.append("dingtalk: missing actionCard object")
            else:
                if not ac.get("title") or not ac.get("text"):
                    errors.append("dingtalk: actionCard requires title and text")
                btns = ac.get("btns")
                if not isinstance(btns, list) or not btns:
                    errors.append("dingtalk: actionCard.btns must be non-empty list")
                else:
                    for idx, btn in enumerate(btns):
                        if not isinstance(btn, Mapping) or not btn.get("title") or not btn.get("actionURL"):
                            errors.append(f"dingtalk: actionCard.btns[{idx}] missing title/actionURL")
        elif msgtype == "markdown":
            md = payload.get("markdown")
            if not isinstance(md, Mapping) or not md.get("title") or not md.get("text"):
                errors.append("dingtalk: markdown requires title and text")
        else:
            errors.append(f"dingtalk: unsupported msgtype {msgtype!r}")
        return errors

    if key in {"wecom", "wechat-work"}:
        msgtype = payload.get("msgtype")
        if msgtype == "template_card":
            tc = payload.get("template_card")
            if not isinstance(tc, Mapping):
                errors.append("wecom: missing template_card object")
                return errors
            card_type = tc.get("card_type")
            if card_type not in {"text_notice", "button_interaction"}:
                errors.append(f"wecom: unsupported card_type {card_type!r}")
            main_title = tc.get("main_title")
            if not isinstance(main_title, Mapping) or not main_title.get("title"):
                errors.append("wecom: template_card.main_title.title required")
            hcl = tc.get("horizontal_content_list", [])
            if not isinstance(hcl, list) or len(hcl) > 6:
                errors.append("wecom: horizontal_content_list must be a list of <= 6 items")
            if card_type == "button_interaction":
                btns = tc.get("button_list")
                if not isinstance(btns, list) or not btns:
                    errors.append("wecom: button_interaction requires button_list")
        elif msgtype == "markdown":
            md = payload.get("markdown")
            if not isinstance(md, Mapping) or not md.get("content"):
                errors.append("wecom: markdown requires content")
        else:
            errors.append(f"wecom: unsupported msgtype {msgtype!r}")
        return errors

    errors.append(f"unsupported platform: {platform!r}")
    return errors


def sample_cards() -> dict[str, CardSpec]:
    """Return representative Alert, Report, and Approval cards for demos/previews."""
    alert = AlertCard(
        title="支付网关 P99 延迟突增",
        summary="核心集群 checkout-api P99 延迟升至 1,420ms；值班负责人请联系 13800138000 或 alice.ops@example.com，排查token=demo_placeholder_tok_9876。",
        severity="critical",
        source="Prometheus / cn-east",
        service="checkout-api",
        timestamp="2026-12-19 04:15:00 UTC",
        tags=("prod", "slo-burn", "latency"),
        fields=(
            CardField("P99 延迟", "1,420 ms"),
            CardField("错误率", "2.84%"),
            CardField("影响节点", "10.24.18.42"),
            CardField("值班身份证", "110101199001011234"),
        ),
        actions=(
            CardAction("打开监控面板", "https://monitor.example.internal/checkout", style="primary"),
            CardAction("查看值班 Runbook", "https://wiki.example.internal/runbook/p99", style="default"),
        ),
    )

    report = ReportCard(
        title="多平台机器人网关日报",
        summary="过去 24 小时所有签发通知已完成幂等投递，零未处理异常。",
        period="2026-12-18",
        status="success",
        timestamp="2026-12-19 00:05:00 UTC",
        metrics=(
            CardField("投递成功率", "99.94%"),
            CardField("总消息数", "12,480"),
            CardField("幂等去重", "183"),
            CardField("DLQ 回放", "4"),
        ),
        highlights=(
            "飞书 / 钉钉 / 企业微信三端签名校验 100% 通过",
            "拦截重放与时钟偏移异常请求 19 次",
            "PII 自动脱敏已拦截 42 条敏感字段",
        ),
        actions=(
            CardAction("查看审计报表", "https://portal.example.internal/reports/bot-daily", style="primary"),
        ),
    )

    approval = ApprovalCard(
        title="生产环境热修复发布审批",
        summary="申请向 prod-cn-east 滚动发布 bot-gateway v0.1.0，修复瞬时 503 重试退避参数。",
        approval_id="APR-20261219-0042",
        requester="张伟 (zhangwei@example.com)",
        expires_at="2026-12-19 06:00:00 UTC",
        severity="warning",
        timestamp="2026-12-19 04:12:00 UTC",
        details=(
            CardField("目标环境", "prod-cn-east"),
            CardField("变更版本", "v0.1.0 -> v0.1.1"),
            CardField("回滚耗时", "< 30s"),
            CardField("联系电话", "13912345678"),
        ),
        approve_url="https://ops.example.internal/approvals/APR-20261219-0042/approve",
        reject_url="https://ops.example.internal/approvals/APR-20261219-0042/reject",
        callback_data={"env": "prod", "service": "bot-gateway"},
    )

    return {"alert": alert, "report": report, "approval": approval}
