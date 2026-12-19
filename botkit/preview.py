"""Zero-CDN single-file HTML card previewer and live webhook debugger UI.

Every dynamic value is escaped with `html.escape(..., quote=True)` and embedded
JSON blocks neutralize `<`, `>`, `&`, and Unicode line separators so untrusted
card fields can never break out of `<script>` or inject markup.
"""

from __future__ import annotations

import html
import json
import re
from typing import Any, Mapping

from .cards import CardSpec, compile_card, sample_cards

# Reject external resource loading inside generated HTML (zero-CDN guarantee).
_EXTERNAL_REF_RE = re.compile(
    r"""(?:<(?:script|img|iframe|audio|video|source|embed|object)\b[^>]*\b(?:src|data)\s*=\s*['"]?\s*(?:https?:)?//)"""
    r"""|(?:<link\b[^>]*\bhref\s*=\s*['"]?\s*(?:https?:)?//)"""
    r"""|(?:@import\s+(?:url\()?['"]?\s*(?:https?:)?//)"""
    r"""|(?:url\(\s*['"]?\s*(?:https?:)?//)""",
    re.IGNORECASE,
)


def assert_zero_cdn(html_doc: str) -> None:
    """Raise AssertionError if `html_doc` references any external CDN/network asset."""
    match = _EXTERNAL_REF_RE.search(html_doc)
    if match:
        raise AssertionError(f"External asset reference detected: {match.group(0)!r}")


def _safe_json_for_script(data: Any) -> str:
    raw = json.dumps(data, ensure_ascii=False)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def render_preview_html(
    cards: Mapping[str, CardSpec] | None = None,
    *,
    demo_report: Mapping[str, Any] | None = None,
    live_mode: bool = False,
    title: str = "feishu-bot-sdk-lite · 多平台卡片预览与签名调试台",
) -> str:
    """Render a standalone zero-CDN HTML preview and webhook debugger page."""
    card_map = dict(cards) if cards is not None else sample_cards()
    compiled_bundle: dict[str, dict[str, dict[str, Any]]] = {}
    for name, spec in card_map.items():
        compiled_bundle[name] = {
            "raw": {
                "feishu": compile_card(spec, "feishu", redact_pii=False),
                "dingtalk": compile_card(spec, "dingtalk", redact_pii=False),
                "wecom": compile_card(spec, "wecom", redact_pii=False),
            },
            "redacted": {
                "feishu": compile_card(spec, "feishu", redact_pii=True),
                "dingtalk": compile_card(spec, "dingtalk", redact_pii=True),
                "wecom": compile_card(spec, "wecom", redact_pii=True),
            },
        }

    # Build server-escaped summary tables for instant no-JS inspection & XSS safety.
    report_section = ""
    if demo_report:
        stats = demo_report.get("outbox_stats", {})
        by_status = stats.get("by_status", {})
        checks = demo_report.get("security_checks", [])
        cb_map = stats.get("circuit_breakers", {})
        rows_html = []
        for item in checks:
            ok_badge = (
                '<span class="badge badge-ok">PASS</span>'
                if item.get("passed")
                else '<span class="badge badge-bad">FAIL</span>'
            )
            rows_html.append(
                "<tr>"
                f"<td>{_esc(item.get('case', ''))}</td>"
                f"<td><code>{_esc(item.get('platform', ''))}</code></td>"
                f"<td>{_esc(item.get('expected', ''))}</td>"
                f"<td>{_esc(item.get('actual', ''))}</td>"
                f"<td>{ok_badge}</td>"
                "</tr>"
            )
        cb_badges = " ".join(
            f'<span class="pill">{_esc(k)}: {_esc(v.get("state", "closed"))}</span>'
            for k, v in sorted(cb_map.items())
        )
        report_section = f"""
        <section class="panel">
          <div class="panel-head">
            <h2>端到端回环投递与安全拒绝报告</h2>
            <div class="pills">{cb_badges}</div>
          </div>
          <div class="kpi-grid">
            <div class="kpi"><span class="kpi-label">已投递 (sent)</span><strong>{_esc(by_status.get("sent", 0))}</strong></div>
            <div class="kpi"><span class="kpi-label">死信队列 (dlq)</span><strong>{_esc(by_status.get("dlq", 0))}</strong></div>
            <div class="kpi"><span class="kpi-label">总尝试次数</span><strong>{_esc(stats.get("total_attempts", 0))}</strong></div>
            <div class="kpi"><span class="kpi-label">SQLite 日志模式</span><strong>{_esc(stats.get("journal_mode", ""))}</strong></div>
            <div class="kpi"><span class="kpi-label">幂等去重拦截</span><strong>{_esc(demo_report.get("deduplicated_count", 0))}</strong></div>
            <div class="kpi"><span class="kpi-label">DLQ 回放成功</span><strong>{_esc(demo_report.get("dlq_replayed", 0))}</strong></div>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>测试用例</th><th>平台</th><th>预期</th><th>实测</th><th>状态</th></tr></thead>
              <tbody>{"".join(rows_html)}</tbody>
            </table>
          </div>
        </section>
        """

    card_options_html = "".join(
        f'<button type="button" class="tab-btn" data-card="{_esc(name)}">{_esc(name.upper())} · {_esc(spec.title)}</button>'
        for name, spec in card_map.items()
    )

    debugger_panel = ""
    if live_mode:
        debugger_panel = """
        <section class="panel">
          <div class="panel-head"><h2>实时签名校验调试器 (POST /api/verify)</h2></div>
          <div class="dbg-grid">
            <label>平台
              <select id="dbg-platform">
                <option value="feishu-bot">feishu-bot (自定义机器人)</option>
                <option value="feishu-event">feishu-event (X-Lark-Signature)</option>
                <option value="dingtalk">dingtalk (URL-encoded Base64)</option>
                <option value="wecom">wecom (X-Timestamp / X-Nonce / X-Signature)</option>
              </select>
            </label>
            <label>Secret / Encrypt Key
              <input id="dbg-secret" type="text" value="demo-wecom-hmac-signing-key" autocomplete="off">
            </label>
            <label>Timestamp
              <input id="dbg-ts" type="text" placeholder="Epoch 秒或毫秒">
            </label>
            <label>Nonce (Event / WeCom)
              <input id="dbg-nonce" type="text" placeholder="可选随机数">
            </label>
            <label class="span-2">Signature
              <input id="dbg-sig" type="text" placeholder="待验证签名">
            </label>
            <label class="span-2">Raw Body (UTF-8)
              <textarea id="dbg-body" rows="4">{"msg_type":"text","content":{"text":"hello"}}</textarea>
            </label>
          </div>
          <div class="dbg-actions">
            <button type="button" class="primary-btn" id="dbg-sign-btn">生成当前时间戳签名</button>
            <button type="button" class="tab-btn" id="dbg-verify-btn">调用 /api/verify 验签</button>
          </div>
          <pre id="dbg-output" class="code-box">点击按钮执行签名或校验...</pre>
        </section>
        """

    embedded_data = _safe_json_for_script(compiled_bundle)
    first_card_key = next(iter(card_map.keys()), "alert")
    first_card_esc = _safe_json_for_script(first_card_key)

    html_doc = f"""<!DOCTYPE html>
<html lang="zh-CN" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)}</title>
<style>
:root {{
  --bg: #0f172a;
  --surface: #1e293b;
  --surface-2: #0b1220;
  --border: #334155;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --accent: #38bdf8;
  --ok: #22c55e;
  --warn: #f59e0b;
  --bad: #ef4444;
  --shadow: 0 12px 32px rgba(0,0,0,0.35);
}}
html[data-theme="light"] {{
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-2: #f1f5f9;
  --border: #cbd5e1;
  --text: #0f172a;
  --muted: #475569;
  --accent: #0284c7;
  --shadow: 0 8px 24px rgba(15,23,42,0.08);
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}}
.container {{ max-width: 1200px; margin: 0 auto; padding: 24px 18px 48px; }}
header.topbar {{
  display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between;
  margin-bottom: 20px; padding-bottom: 14px; border-bottom: 1px solid var(--border);
}}
h1 {{ font-size: 1.35rem; margin: 0; letter-spacing: -0.01em; }}
.subtitle {{ color: var(--muted); font-size: 0.88rem; margin: 4px 0 0; }}
.toolbar {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
.panel {{
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
  padding: 18px; margin-bottom: 18px; box-shadow: var(--shadow);
}}
.panel-head {{
  display: flex; flex-wrap: wrap; gap: 10px; justify-content: space-between; align-items: center;
  margin-bottom: 14px;
}}
h2 {{ font-size: 1.02rem; margin: 0; }}
.tab-row {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }}
.tab-btn, .primary-btn {{
  cursor: pointer; border: 1px solid var(--border); background: var(--surface-2); color: var(--text);
  padding: 7px 12px; border-radius: 8px; font-size: 0.85rem; transition: border-color .15s;
}}
.tab-btn.active, .primary-btn {{
  border-color: var(--accent); background: var(--accent); color: #0b1220; font-weight: 600;
}}
.split-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }}
.mock-card {{
  border: 1px solid var(--border); border-radius: 10px; overflow: hidden; background: var(--surface-2);
}}
.mock-card-header {{
  padding: 12px 14px; font-weight: 700; color: #fff; background: #0284c7;
  display: flex; justify-content: space-between; align-items: center; gap: 8px;
}}
.hdr-red {{ background: #dc2626; }}
.hdr-orange {{ background: #d97706; }}
.hdr-green {{ background: #16a34a; }}
.hdr-blue {{ background: #2563eb; }}
.mock-card-body {{ padding: 14px; font-size: 0.9rem; }}
.mock-fields {{
  display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; margin: 12px 0;
}}
.mock-field {{
  padding: 8px; border-radius: 6px; border: 1px solid var(--border); background: var(--surface);
  font-size: 0.82rem; word-break: break-word;
}}
.mock-field b {{ display: block; color: var(--muted); font-size: 0.75rem; margin-bottom: 2px; }}
.mock-actions {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }}
.mock-btn {{
  padding: 6px 12px; border-radius: 6px; border: 1px solid var(--border);
  font-size: 0.8rem; background: var(--surface); color: var(--text);
}}
.mock-btn.primary {{ border-color: var(--accent); color: var(--accent); }}
.mock-btn.danger {{ border-color: var(--bad); color: var(--bad); }}
.mock-note {{
  margin-top: 12px; padding-top: 8px; border-top: 1px dashed var(--border);
  color: var(--muted); font-size: 0.78rem;
}}
.code-box {{
  margin: 0; padding: 12px; border-radius: 8px; border: 1px solid var(--border);
  background: var(--surface-2); font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.78rem; overflow: auto; max-height: 430px; white-space: pre-wrap; word-break: break-word;
}}
.kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 14px; }}
.kpi {{
  background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px;
}}
.kpi-label {{ display: block; color: var(--muted); font-size: 0.76rem; }}
.kpi strong {{ font-size: 1.2rem; }}
.table-wrap {{ overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; font-size: 0.83rem; }}
th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
th {{ color: var(--muted); font-weight: 600; }}
.badge {{ padding: 2px 8px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; }}
.badge-ok {{ background: rgba(34,197,94,0.18); color: #4ade80; }}
.badge-bad {{ background: rgba(239,68,68,0.18); color: #f87171; }}
.pill {{
  display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 0.75rem;
  border: 1px solid var(--border); background: var(--surface-2);
}}
.dbg-grid {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; margin-bottom: 12px; }}
.dbg-grid label {{ display: flex; flex-direction: column; gap: 4px; font-size: 0.8rem; color: var(--muted); }}
.dbg-grid input, .dbg-grid select, .dbg-grid textarea {{
  padding: 7px 10px; border-radius: 6px; border: 1px solid var(--border);
  background: var(--surface-2); color: var(--text); font-family: inherit; font-size: 0.84rem;
}}
.span-2 {{ grid-column: span 2; }}
.dbg-actions {{ display: flex; gap: 8px; margin-bottom: 10px; }}
@media (max-width: 640px) {{
  .dbg-grid {{ grid-template-columns: 1fr; }}
  .span-2 {{ grid-column: span 1; }}
}}
@media print {{
  body {{ background: #fff; color: #000; }}
  .toolbar, .dbg-actions {{ display: none; }}
  .panel {{ box-shadow: none; break-inside: avoid; }}
}}
</style>
</head>
<body>
<div class="container">
  <header class="topbar">
    <div>
      <h1>{_esc(title)}</h1>
      <p class="subtitle">纯 Python 3.10+ 标准库 · 零外部依赖 · 零 CDN 离线可用 · Feishu / DingTalk / WeCom</p>
    </div>
    <div class="toolbar">
      <button type="button" class="tab-btn" id="pii-toggle">PII 脱敏：关闭</button>
      <button type="button" class="tab-btn" id="theme-toggle">切换明暗主题</button>
    </div>
  </header>

  <section class="panel">
    <div class="panel-head">
      <h2>统一卡片 DSL 编译与多端预览</h2>
      <div class="tab-row" id="platform-tabs" style="margin:0;">
        <button type="button" class="tab-btn active" data-platform="feishu">飞书 Interactive</button>
        <button type="button" class="tab-btn" data-platform="dingtalk">钉钉 ActionCard / MD</button>
        <button type="button" class="tab-btn" data-platform="wecom">企微 TemplateCard</button>
      </div>
    </div>
    <div class="tab-row" id="card-tabs">{card_options_html}</div>
    <div class="split-grid">
      <div>
        <div id="visual-preview" class="mock-card"></div>
      </div>
      <div>
        <pre id="json-preview" class="code-box"></pre>
      </div>
    </div>
  </section>

  {report_section}
  {debugger_panel}
</div>

<script id="bundle-data" type="application/json">{embedded_data}</script>
<script>
(function() {{
  const data = JSON.parse(document.getElementById("bundle-data").textContent);
  let activeCard = {first_card_esc};
  let activePlatform = "feishu";
  let redactPii = false;

  function el(tag, attrs, text) {{
    const node = document.createElement(tag);
    if (attrs) {{
      for (const [k, v] of Object.entries(attrs)) {{
        if (k === "className") node.className = v;
        else node.setAttribute(k, v);
      }}
    }}
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }}

  function renderFeishu(payload, host) {{
    const card = payload.card || {{}};
    const hdr = card.header || {{}};
    const color = hdr.template || "blue";
    const h = el("div", {{ className: "mock-card-header hdr-" + color }});
    h.appendChild(el("span", null, (hdr.title && hdr.title.content) || ""));
    h.appendChild(el("span", {{ className: "pill" }}, "Feishu"));
    host.appendChild(h);

    const body = el("div", {{ className: "mock-card-body" }});
    for (const item of (card.elements || [])) {{
      if (item.tag === "div" && item.text) {{
        body.appendChild(el("div", {{ style: "margin-bottom:8px;white-space:pre-line;" }}, item.text.content));
      }} else if (item.tag === "div" && Array.isArray(item.fields)) {{
        const grid = el("div", {{ className: "mock-fields" }});
        for (const f of item.fields) {{
          const cell = el("div", {{ className: "mock-field" }});
          const parts = String((f.text && f.text.content) || "").split("\\n");
          cell.appendChild(el("b", null, parts[0].replace(/\\*\\*/g, "")));
          cell.appendChild(el("span", null, parts.slice(1).join(" ")));
          grid.appendChild(cell);
        }}
        body.appendChild(grid);
      }} else if (item.tag === "action" && Array.isArray(item.actions)) {{
        const row = el("div", {{ className: "mock-actions" }});
        for (const btn of item.actions) {{
          const cls = "mock-btn " + (btn.type === "primary" ? "primary" : (btn.type === "danger" ? "danger" : ""));
          row.appendChild(el("span", {{ className: cls }}, (btn.text && btn.text.content) || ""));
        }}
        body.appendChild(row);
      }} else if (item.tag === "note" && Array.isArray(item.elements)) {{
        body.appendChild(el("div", {{ className: "mock-note" }}, item.elements.map(x => x.content || "").join(" ")));
      }}
    }}
    host.appendChild(body);
  }}

  function renderDingTalk(payload, host) {{
    const ac = payload.actionCard || payload.markdown || {{}};
    const h = el("div", {{ className: "mock-card-header hdr-blue" }});
    h.appendChild(el("span", null, ac.title || ""));
    h.appendChild(el("span", {{ className: "pill" }}, "DingTalk " + (payload.msgtype || "")));
    host.appendChild(h);

    const body = el("div", {{ className: "mock-card-body" }});
    body.appendChild(el("div", {{ style: "white-space:pre-line;" }}, ac.text || ""));
    if (Array.isArray(ac.btns)) {{
      const row = el("div", {{ className: "mock-actions" }});
      for (const btn of ac.btns) {{
        row.appendChild(el("span", {{ className: "mock-btn primary" }}, btn.title || ""));
      }}
      body.appendChild(row);
    }}
    host.appendChild(body);
  }}

  function renderWeCom(payload, host) {{
    const tc = payload.template_card || {{}};
    const mt = tc.main_title || {{}};
    const h = el("div", {{ className: "mock-card-header hdr-green" }});
    h.appendChild(el("span", null, mt.title || ""));
    h.appendChild(el("span", {{ className: "pill" }}, "WeCom " + (tc.card_type || payload.msgtype || "")));
    host.appendChild(h);

    const body = el("div", {{ className: "mock-card-body" }});
    if (mt.desc) body.appendChild(el("div", {{ style: "color:var(--muted);font-size:0.8rem;margin-bottom:6px;" }}, mt.desc));
    if (tc.emphasis_content && tc.emphasis_content.title) {{
      body.appendChild(el("div", {{ style: "font-size:1.35rem;font-weight:700;margin-bottom:6px;" }}, tc.emphasis_content.title + " · " + (tc.emphasis_content.desc || "")));
    }}
    if (tc.sub_title_text) body.appendChild(el("div", {{ style: "white-space:pre-line;margin-bottom:8px;" }}, tc.sub_title_text));
    if (Array.isArray(tc.horizontal_content_list) && tc.horizontal_content_list.length) {{
      const grid = el("div", {{ className: "mock-fields" }});
      for (const item of tc.horizontal_content_list) {{
        const cell = el("div", {{ className: "mock-field" }});
        cell.appendChild(el("b", null, item.keyname || ""));
        cell.appendChild(el("span", null, item.value || ""));
        grid.appendChild(cell);
      }}
      body.appendChild(grid);
    }}
    if (Array.isArray(tc.button_list) && tc.button_list.length) {{
      const row = el("div", {{ className: "mock-actions" }});
      for (const btn of tc.button_list) {{
        const cls = "mock-btn " + (btn.style === 1 ? "primary" : (btn.style === 3 ? "danger" : ""));
        row.appendChild(el("span", {{ className: cls }}, btn.text || ""));
      }}
      body.appendChild(row);
    }}
    host.appendChild(body);
  }}

  function render() {{
    const entry = data[activeCard];
    if (!entry) return;
    const modeKey = redactPii ? "redacted" : "raw";
    const payload = entry[modeKey][activePlatform];
    const host = document.getElementById("visual-preview");
    host.innerHTML = "";
    if (activePlatform === "feishu") renderFeishu(payload, host);
    else if (activePlatform === "dingtalk") renderDingTalk(payload, host);
    else renderWeCom(payload, host);
    document.getElementById("json-preview").textContent = JSON.stringify(payload, null, 2);

    document.querySelectorAll("#card-tabs .tab-btn").forEach(btn => {{
      btn.classList.toggle("active", btn.dataset.card === activeCard);
    }});
    document.querySelectorAll("#platform-tabs .tab-btn").forEach(btn => {{
      btn.classList.toggle("active", btn.dataset.platform === activePlatform);
    }});
    const piiBtn = document.getElementById("pii-toggle");
    piiBtn.textContent = "PII 脱敏：" + (redactPii ? "开启" : "关闭");
    piiBtn.classList.toggle("active", redactPii);
  }}

  document.querySelectorAll("#card-tabs .tab-btn").forEach(btn => {{
    btn.addEventListener("click", () => {{ activeCard = btn.dataset.card; render(); }});
  }});
  document.querySelectorAll("#platform-tabs .tab-btn").forEach(btn => {{
    btn.addEventListener("click", () => {{ activePlatform = btn.dataset.platform; render(); }});
  }});
  document.getElementById("pii-toggle").addEventListener("click", () => {{
    redactPii = !redactPii; render();
  }});
  document.getElementById("theme-toggle").addEventListener("click", () => {{
    const root = document.documentElement;
    root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
  }});

  const signBtn = document.getElementById("dbg-sign-btn");
  const verifyBtn = document.getElementById("dbg-verify-btn");
  if (signBtn && verifyBtn) {{
    signBtn.addEventListener("click", async () => {{
      const res = await fetch("/api/sign", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{
          platform: document.getElementById("dbg-platform").value,
          secret: document.getElementById("dbg-secret").value,
          body: document.getElementById("dbg-body").value,
        }})
      }});
      const json = await res.json();
      if (json.timestamp) document.getElementById("dbg-ts").value = json.timestamp;
      if (json.nonce !== undefined) document.getElementById("dbg-nonce").value = json.nonce;
      if (json.signature) document.getElementById("dbg-sig").value = json.signature;
      document.getElementById("dbg-output").textContent = JSON.stringify(json, null, 2);
    }});
    verifyBtn.addEventListener("click", async () => {{
      const res = await fetch("/api/verify", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{
          platform: document.getElementById("dbg-platform").value,
          secret: document.getElementById("dbg-secret").value,
          timestamp: document.getElementById("dbg-ts").value,
          nonce: document.getElementById("dbg-nonce").value,
          signature: document.getElementById("dbg-sig").value,
          body: document.getElementById("dbg-body").value,
        }})
      }});
      const json = await res.json();
      document.getElementById("dbg-output").textContent = JSON.stringify(json, null, 2);
    }});
  }}

  render();
}})();
</script>
</body>
</html>
"""
    assert_zero_cdn(html_doc)
    return html_doc
