"""Command-line interface for feishu-bot-sdk-lite (`demo`, `verify-sig`, `serve`)."""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Any, Mapping
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from .cards import compile_all, sample_cards
from .dispatcher import FlakyMultiPlatformMock, OutboxDispatcher
from .preview import assert_zero_cdn, render_preview_html
from .signers import (
    DEFAULT_MAX_SKEW_SECONDS,
    DingTalkBotSigner,
    FeishuBotSigner,
    FeishuEventSigner,
    WeComHmacSigner,
    normalize_platform,
    sign_request,
    verify_request,
)

_MAX_DEBUG_BODY_BYTES = 1_048_576


def _raw_post(
    url: str,
    body_bytes: bytes,
    headers: Mapping[str, str],
    timeout: float = 5.0,
) -> tuple[int, dict[str, Any]]:
    req = Request(url=url, data=body_bytes, headers=dict(headers), method="POST")
    try:
        with urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            data = json.loads(resp.read().decode("utf-8"))
            return status, data
    except HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp else "{}"
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = {"raw": raw}
        return int(exc.code), data


def _extract_reason(data: Mapping[str, Any]) -> str:
    return str(data.get("msg") or data.get("errmsg") or data.get("error") or "")


def run_demo(*, out_dir: str | Path | None = None, redact_pii: bool = True, mask_ips: bool = False) -> dict[str, Any]:
    """Execute end-to-end signed loopback delivery, retry, circuit breaker, DLQ replay, and attack probes."""
    secrets = {
        "feishu-bot": "demo-feishu-bot-signing-key",
        "feishu-event": "demo-feishu-event-encrypt-key",
        "dingtalk": "demo-dingtalk-signing-key",
        "wecom": "demo-wecom-hmac-signing-key",
    }
    cards = sample_cards()
    tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
    if out_dir is not None:
        out_path = Path(out_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        db_path = out_path / "demo_outbox.db"
        if db_path.exists():
            db_path.unlink()
        for suffix in ("-wal", "-shm"):
            sidecar = out_path / f"demo_outbox.db{suffix}"
            if sidecar.exists():
                sidecar.unlink()
    else:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="botkit-demo-")
        out_path = Path(tmp_ctx.name)
        db_path = out_path / "demo_outbox.db"

    try:
        with FlakyMultiPlatformMock(secrets=secrets) as mock:
            with OutboxDispatcher(
                db_path,
                secrets=secrets,
                max_attempts=3,
                base_backoff_seconds=0.02,
                max_backoff_seconds=0.1,
                failure_threshold=2,
                recovery_timeout=0.05,
            ) as dispatcher:
                # Phase 1: Deliver Alert/Report/Approval across all 3 platforms + flaky DingTalk recovery.
                mock.fail_next("dingtalk", count=2, status=503)
                dedup_hits = 0
                total_redactions: dict[str, int] = {}
                for card_name, card_spec in cards.items():
                    for plat in ("feishu-bot", "dingtalk", "wecom"):
                        res = dispatcher.enqueue(
                            plat,
                            mock.url_for(plat),
                            card_spec,
                            idempotency_key=f"demo-{card_name}-{plat}",
                            redact_pii=redact_pii,
                            mask_ips=mask_ips,
                        )
                        for k, v in res.redaction_counts.items():
                            total_redactions[k] = total_redactions.get(k, 0) + v

                dup_res = dispatcher.enqueue(
                    "feishu-bot",
                    mock.url_for("feishu-bot"),
                    cards["alert"],
                    idempotency_key="demo-alert-feishu-bot",
                    redact_pii=redact_pii,
                )
                if dup_res.deduplicated:
                    dedup_hits += 1

                phase1 = dispatcher.drain(max_rounds=10, max_sleep_seconds=0.1)

                # Phase 2: Persistent WeCom outage -> circuit breaker open + DLQ -> recovery + manual replay.
                mock.set_always_fail("wecom", True, status=503)
                outage_res = dispatcher.enqueue(
                    "wecom",
                    mock.url_for("wecom"),
                    cards["alert"],
                    idempotency_key="demo-wecom-dlq-recovery",
                    max_attempts=2,
                    redact_pii=redact_pii,
                    mask_ips=mask_ips,
                )
                phase2_outage = dispatcher.drain(max_rounds=10, max_sleep_seconds=0.1)
                cb_during_outage = dispatcher.circuit_breaker.snapshot("wecom")["wecom"].state
                dlq_before_replay = len(dispatcher.list_dlq(platform="wecom"))

                mock.set_always_fail("wecom", False)
                replayed = dispatcher.replay_dlq(
                    idempotency_key=outage_res.idempotency_key,
                    reset_circuit=True,
                )
                phase2_recovery = dispatcher.drain(max_rounds=10, max_sleep_seconds=0.1)
                stats = dispatcher.stats()

            # Phase 3: Live security attack rejection checks against mock receivers.
            security_checks: list[dict[str, Any]] = []

            def _record_check(case: str, platform: str, expected: str, status: int, data: Mapping[str, Any]) -> None:
                actual = f"{status}:{_extract_reason(data)}"
                security_checks.append(
                    {
                        "case": case,
                        "platform": platform,
                        "expected": expected,
                        "actual": actual,
                        "passed": actual == expected,
                    }
                )

            now_s = int(time.time())
            now_ms = int(time.time() * 1000)

            # 1) Feishu bot valid & tampered
            ok_fb = sign_request("feishu-bot", mock.url_for("feishu-bot"), {"msg_type": "text", "content": {"text": "probe"}}, secrets["feishu-bot"], timestamp=now_s)
            st, data = _raw_post(ok_fb.url, ok_fb.body_bytes, ok_fb.headers)
            _record_check("valid_delivery", "feishu-bot", "200:ok", st, data)

            tampered_fb = json.loads(ok_fb.body_bytes.decode("utf-8"))
            tampered_fb["sign"] = "invalid_signature_base64=="
            st, data = _raw_post(mock.url_for("feishu-bot"), json.dumps(tampered_fb).encode("utf-8"), ok_fb.headers)
            _record_check("tampered_signature", "feishu-bot", "403:signature_mismatch", st, data)

            # 2) Feishu event callback valid, tampered body, replay
            ev_payload = {"schema": "2.0", "header": {"event_type": "im.message.receive_v1"}}
            ok_fe = sign_request("feishu-event", mock.url_for("feishu-event"), ev_payload, secrets["feishu-event"], timestamp=now_s, nonce="demo-fe-nonce-1")
            st, data = _raw_post(ok_fe.url, ok_fe.body_bytes, ok_fe.headers)
            _record_check("valid_delivery", "feishu-event", "200:ok", st, data)

            st, data = _raw_post(ok_fe.url, ok_fe.body_bytes + b" ", ok_fe.headers)
            _record_check("tampered_body", "feishu-event", "403:signature_mismatch", st, data)

            st, data = _raw_post(ok_fe.url, ok_fe.body_bytes, ok_fe.headers)
            _record_check("nonce_replay", "feishu-event", "403:replay_detected", st, data)

            # 3) DingTalk tampered & timestamp skew
            bad_dt = sign_request("dingtalk", mock.url_for("dingtalk"), {"msgtype": "text", "text": {"content": "probe"}}, secrets["dingtalk"], timestamp=now_ms)
            tampered_dt_url = bad_dt.url.rsplit("sign=", 1)[0] + "sign=bad%2Bsig%3D"
            st, data = _raw_post(tampered_dt_url, bad_dt.body_bytes, bad_dt.headers)
            _record_check("tampered_signature", "dingtalk", "403:signature_mismatch", st, data)

            skew_dt = sign_request("dingtalk", mock.url_for("dingtalk"), {"msgtype": "text", "text": {"content": "old"}}, secrets["dingtalk"], timestamp=now_ms - 900_000)
            st, data = _raw_post(skew_dt.url, skew_dt.body_bytes, skew_dt.headers)
            _record_check("timestamp_skew", "dingtalk", "403:timestamp_skew", st, data)

            # 4) WeCom valid, tampered, skew, nonce replay
            ok_wc = sign_request("wecom", mock.url_for("wecom"), {"msgtype": "text", "text": {"content": "probe"}}, secrets["wecom"], timestamp=now_s, nonce="demo-wc-nonce-1")
            st, data = _raw_post(ok_wc.url, ok_wc.body_bytes, ok_wc.headers)
            _record_check("valid_delivery", "wecom", "200:ok", st, data)

            bad_wc_hdrs = dict(ok_wc.headers)
            bad_wc_hdrs["X-Signature"] = "0" * 64
            st, data = _raw_post(ok_wc.url, ok_wc.body_bytes, bad_wc_hdrs)
            _record_check("tampered_signature", "wecom", "403:signature_mismatch", st, data)

            skew_wc = sign_request("wecom", mock.url_for("wecom"), {"msgtype": "text", "text": {"content": "old"}}, secrets["wecom"], timestamp=now_s - 900, nonce="demo-wc-nonce-skew")
            st, data = _raw_post(skew_wc.url, skew_wc.body_bytes, skew_wc.headers)
            _record_check("timestamp_skew", "wecom", "403:timestamp_skew", st, data)

            st, data = _raw_post(ok_wc.url, ok_wc.body_bytes, ok_wc.headers)
            _record_check("nonce_replay", "wecom", "403:replay_detected", st, data)

            report: dict[str, Any] = {
                "redact_pii": redact_pii,
                "mask_ips": mask_ips,
                "redaction_counts": total_redactions,
                "deduplicated_count": dedup_hits,
                "phase1_dispatch": phase1.to_dict(),
                "phase2_outage": phase2_outage.to_dict(),
                "circuit_state_during_outage": cb_during_outage,
                "dlq_before_replay": dlq_before_replay,
                "dlq_replayed": replayed,
                "phase2_recovery": phase2_recovery.to_dict(),
                "outbox_stats": stats,
                "mock_accepted_count": len(mock.accepted_events()),
                "mock_rejected_count": len(mock.rejected_events()),
                "security_checks": security_checks,
                "all_security_checks_passed": all(c["passed"] for c in security_checks),
                "all_messages_sent": stats["by_status"]["sent"] == 10 and stats["by_status"]["dlq"] == 0,
            }

            if out_dir is not None:
                report_path = out_path / "demo_report.json"
                report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
                html_doc = render_preview_html(cards, demo_report=report, live_mode=False)
                assert_zero_cdn(html_doc)
                preview_path = out_path / "preview.html"
                preview_path.write_text(html_doc, encoding="utf-8")
                report["artifacts"] = {
                    "outbox_db": str(db_path),
                    "report_json": str(report_path),
                    "preview_html": str(preview_path),
                }

            return report
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def _read_body_arg(body_arg: str) -> bytes:
    if body_arg.startswith("@"):
        return Path(body_arg[1:]).read_bytes()
    return body_arg.encode("utf-8")


def _handle_verify_sig(args: argparse.Namespace) -> int:
    secret = args.secret
    if args.secret_env:
        secret = os.environ.get(args.secret_env, "")
    if not secret:
        print(json.dumps({"ok": False, "reason": "missing_secret"}, ensure_ascii=False))
        return 2

    norm = normalize_platform(args.platform)
    raw_body = _read_body_arg(args.body)

    if norm == "feishu-bot":
        res = FeishuBotSigner.verify(
            secret,
            args.timestamp,
            args.signature,
            body=raw_body,
            max_skew_seconds=args.max_skew,
            now=args.now,
        )
    elif norm == "feishu-event":
        res = FeishuEventSigner.verify(
            secret,
            raw_body,
            args.timestamp,
            args.nonce,
            args.signature,
            max_skew_seconds=args.max_skew,
            now=args.now,
        )
    elif norm == "dingtalk":
        res = DingTalkBotSigner.verify(
            secret,
            args.timestamp,
            args.signature,
            raw_url_encoded=args.raw_url_encoded,
            body=raw_body,
            max_skew_seconds=args.max_skew,
            now=args.now,
        )
    else:
        res = WeComHmacSigner.verify(
            secret,
            raw_body,
            args.timestamp,
            args.nonce,
            args.signature,
            max_skew_seconds=args.max_skew,
            now=args.now,
        )

    print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
    return 0 if res.ok else 2


def create_debug_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """Create a zero-CDN live card preview & webhook debugger HTTP server."""
    cards = sample_cards()
    page_bytes = render_preview_html(cards, live_mode=True).encode("utf-8")

    class DebugHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, obj: Mapping[str, Any]) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any] | None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length < 0 or length > _MAX_DEBUG_BODY_BYTES:
                self._send_json(413, {"ok": False, "reason": "payload_too_large"})
                return None
            raw = self.rfile.read(length) if length else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"ok": False, "reason": "invalid_json"})
                return None
            if not isinstance(data, dict):
                self._send_json(400, {"ok": False, "reason": "invalid_json"})
                return None
            return data

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/" or path == "/index.html":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; img-src 'self' data:")
                self.send_header("Content-Length", str(len(page_bytes)))
                self.end_headers()
                self.wfile.write(page_bytes)
                return
            if path == "/api/health":
                self._send_json(200, {"ok": True, "service": "feishu-bot-sdk-lite"})
                return
            if path == "/api/cards":
                bundle = {name: compile_all(spec, redact_pii=True) for name, spec in cards.items()}
                self._send_json(200, {"cards": bundle})
                return
            self._send_json(404, {"ok": False, "reason": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            data = self._read_json()
            if data is None:
                return

            if path == "/api/sign":
                try:
                    plat = normalize_platform(str(data.get("platform", "wecom")))
                    secret = str(data.get("secret", ""))
                    raw_body = str(data.get("body", "")).encode("utf-8")
                    if plat == "feishu-bot":
                        ts, sig = FeishuBotSigner.sign(secret)
                        self._send_json(200, {"ok": True, "platform": plat, "timestamp": ts, "nonce": "", "signature": sig})
                    elif plat == "feishu-event":
                        ts, nonce, sig = FeishuEventSigner.sign(secret, raw_body)
                        self._send_json(200, {"ok": True, "platform": plat, "timestamp": ts, "nonce": nonce, "signature": sig})
                    elif plat == "dingtalk":
                        ts, enc, raw_b64 = DingTalkBotSigner.sign(secret)
                        self._send_json(200, {"ok": True, "platform": plat, "timestamp": ts, "nonce": "", "signature": enc, "signature_raw": raw_b64})
                    else:
                        ts, nonce, sig = WeComHmacSigner.sign(secret, raw_body)
                        self._send_json(200, {"ok": True, "platform": plat, "timestamp": ts, "nonce": nonce, "signature": sig})
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "reason": str(exc)})
                return

            if path == "/api/verify":
                try:
                    plat = normalize_platform(str(data.get("platform", "wecom")))
                    secret = str(data.get("secret", ""))
                    ts = data.get("timestamp", "")
                    nonce = str(data.get("nonce", ""))
                    sig = str(data.get("signature", ""))
                    raw_body = str(data.get("body", "")).encode("utf-8")
                    max_skew = int(data.get("max_skew_seconds", DEFAULT_MAX_SKEW_SECONDS))
                    if plat == "feishu-bot":
                        res = verify_request(
                            plat,
                            None,
                            json.dumps({"timestamp": ts, "sign": sig}).encode("utf-8"),
                            secret,
                            max_skew_seconds=max_skew,
                        )
                    elif plat == "feishu-event":
                        res = verify_request(
                            plat,
                            {
                                FeishuEventSigner.HEADER_TIMESTAMP: str(ts),
                                FeishuEventSigner.HEADER_NONCE: nonce,
                                FeishuEventSigner.HEADER_SIGNATURE: sig,
                            },
                            raw_body,
                            secret,
                            max_skew_seconds=max_skew,
                        )
                    elif plat == "dingtalk":
                        res = verify_request(
                            plat,
                            None,
                            raw_body,
                            secret,
                            query_params={"timestamp": str(ts), "sign": sig},
                            raw_url_encoded=True,
                            max_skew_seconds=max_skew,
                        )
                    else:
                        res = verify_request(
                            plat,
                            {
                                WeComHmacSigner.HEADER_TIMESTAMP: str(ts),
                                WeComHmacSigner.HEADER_NONCE: nonce,
                                WeComHmacSigner.HEADER_SIGNATURE: sig,
                            },
                            raw_body,
                            secret,
                            max_skew_seconds=max_skew,
                        )
                    self._send_json(200 if res.ok else 403, res.to_dict())
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "reason": str(exc)})
                return

            self._send_json(404, {"ok": False, "reason": "not_found"})

    return ThreadingHTTPServer((host, port), DebugHandler)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="botkit",
        description="feishu-bot-sdk-lite: zero-dependency multi-platform signed bot gateway SDK.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run live loopback multi-platform delivery & security demo.")
    p_demo.add_argument("--out", default=None, help="Optional directory to write report JSON, WAL DB, and preview.html.")
    pii_group = p_demo.add_mutually_exclusive_group()
    pii_group.add_argument("--redact-pii", dest="redact_pii", action="store_true", default=True, help="Enable automatic PII masking (default).")
    pii_group.add_argument("--no-redact-pii", dest="redact_pii", action="store_false", help="Disable automatic PII masking during demo.")
    p_demo.add_argument("--mask-ips", action="store_true", help="Also mask IPv4 addresses when PII masking is enabled.")

    p_verify = sub.add_parser("verify-sig", help="Verify a webhook signature against documented specs.")
    p_verify.add_argument("--platform", required=True, help="feishu-bot | feishu-event | dingtalk | wecom")
    p_verify.add_argument("--secret", default="", help="Signing secret (prefer --secret-env in shared shells).")
    p_verify.add_argument("--secret-env", default="", help="Environment variable holding the signing secret.")
    p_verify.add_argument("--timestamp", required=True, help="Epoch timestamp (seconds; milliseconds for dingtalk).")
    p_verify.add_argument("--signature", required=True, help="Provided signature value.")
    p_verify.add_argument("--nonce", default="", help="Request nonce (required for feishu-event and wecom).")
    p_verify.add_argument("--body", default="", help="Raw request body string or @path/to/file.")
    p_verify.add_argument("--max-skew", type=int, default=DEFAULT_MAX_SKEW_SECONDS, help="Max allowed clock skew in seconds.")
    p_verify.add_argument("--now", type=float, default=None, help="Optional epoch seconds override for deterministic checks.")
    p_verify.add_argument("--raw-base64", action="store_true", help="For dingtalk: treat --signature as unencoded Base64.")

    p_serve = sub.add_parser("serve", help="Start zero-CDN live card preview & webhook debugger UI.")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1).")
    p_serve.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787).")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "demo":
        report = run_demo(
            out_dir=args.out,
            redact_pii=args.redact_pii,
            mask_ips=args.mask_ips,
        )
        print(json.dumps(report, ensure_ascii=False, indent=2))
        ok = bool(report["all_security_checks_passed"] and report["all_messages_sent"])
        return 0 if ok else 1

    if args.command == "verify-sig":
        args.raw_url_encoded = not args.raw_base64
        return _handle_verify_sig(args)

    if args.command == "serve":
        server = create_debug_server(host=args.host, port=args.port)
        host, port = server.server_address[:2]
        print(f"botkit debug UI serving at http://{host}:{port}/ (Ctrl+C to stop)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown()
            server.server_close()
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
