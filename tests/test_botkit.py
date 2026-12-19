"""Comprehensive stdlib unittest (pytest-compatible) test suite for botkit."""

from __future__ import annotations

import base64
from contextlib import redirect_stdout
import hashlib
import hmac
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock as umock
from urllib.error import HTTPError
from urllib.parse import quote_plus
from urllib.request import Request, urlopen

from botkit.cards import (
    AlertCard,
    ApprovalCard,
    CardAction,
    CardField,
    ReportCard,
    compile_all,
    compile_card,
    mask_pii,
    sample_cards,
    scrub_payload,
    validate_action_url,
    validate_compiled_schema,
)
from botkit.cli import create_debug_server, main as cli_main, run_demo
from botkit.dispatcher import CircuitBreaker, FlakyMultiPlatformMock, OutboxDispatcher
from botkit.preview import assert_zero_cdn, render_preview_html
from botkit.signers import (
    DingTalkBotSigner,
    FeishuBotSigner,
    FeishuEventSigner,
    GenericHmacSigner,
    ReplayWindowCache,
    WeComHmacSigner,
    mask_secret_fingerprint,
    sign_request,
    verify_request,
)


def _http_call(method: str, url: str, body: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, str]:
    req = Request(url=url, data=body, headers=headers or {}, method=method)
    try:
        with urlopen(req, timeout=5.0) as resp:
            return int(getattr(resp, "status", 200)), resp.read().decode("utf-8")
    except HTTPError as exc:
        return int(exc.code), exc.read().decode("utf-8", errors="replace")


class TestSigners(unittest.TestCase):
    def test_feishu_bot_golden_vector_and_tamper(self) -> None:
        secret = "unit-test-feishu-bot-secret"
        ts = "1700000000"
        expected = base64.b64encode(
            hmac.new(f"{ts}\n{secret}".encode("utf-8"), b"", digestmod=hashlib.sha256).digest()
        ).decode("utf-8")

        got_ts, got_sig = FeishuBotSigner.sign(secret, timestamp=ts)
        self.assertEqual(got_ts, ts)
        self.assertEqual(got_sig, expected)

        ok = FeishuBotSigner.verify(secret, ts, got_sig, body=b'{"msg_type":"text"}', now=1700000005)
        self.assertTrue(ok.ok)
        self.assertEqual(ok.reason, "ok")

        bad = FeishuBotSigner.verify(secret, ts, "AAAA" + got_sig[4:], now=1700000005)
        self.assertFalse(bad.ok)
        self.assertEqual(bad.reason, "signature_mismatch")

        wrong_secret = FeishuBotSigner.verify("other-secret", ts, got_sig, now=1700000005)
        self.assertFalse(wrong_secret.ok)
        self.assertEqual(wrong_secret.reason, "signature_mismatch")

    def test_feishu_bot_skew_and_same_second_distinct_body(self) -> None:
        secret = "unit-test-feishu-bot-secret"
        ts = "1700000000"
        _, sig = FeishuBotSigner.sign(secret, timestamp=ts)
        cache = ReplayWindowCache(ttl_seconds=60)

        skew_past = FeishuBotSigner.verify(secret, ts, sig, now=1700000301, max_skew_seconds=300)
        self.assertFalse(skew_past.ok)
        self.assertEqual(skew_past.reason, "timestamp_skew")

        skew_future = FeishuBotSigner.verify(secret, ts, sig, now=1699999699, max_skew_seconds=300)
        self.assertFalse(skew_future.ok)
        self.assertEqual(skew_future.reason, "timestamp_skew")

        bad_ts = FeishuBotSigner.verify(secret, "1700000000.5", sig, now=1700000000)
        self.assertFalse(bad_ts.ok)
        self.assertEqual(bad_ts.reason, "invalid_timestamp")

        r1 = FeishuBotSigner.verify(secret, ts, sig, body=b'{"n":1}', now=1700000001, replay_cache=cache)
        r2 = FeishuBotSigner.verify(secret, ts, sig, body=b'{"n":2}', now=1700000001, replay_cache=cache)
        r3 = FeishuBotSigner.verify(secret, ts, sig, body=b'{"n":1}', now=1700000002, replay_cache=cache)
        self.assertTrue(r1.ok)
        self.assertTrue(r2.ok)
        self.assertFalse(r3.ok)
        self.assertEqual(r3.reason, "replay_detected")

    def test_feishu_event_golden_vector_tamper_and_replay(self) -> None:
        encrypt_key = "unit-test-encrypt-key"
        ts = "1700000000"
        nonce = "nonce-abc-123"
        body = '{"event":"你好飞书"}'.encode("utf-8")
        expected = hashlib.sha256(f"{ts}{nonce}{encrypt_key}".encode("utf-8") + body).hexdigest()

        got_ts, got_nonce, got_sig = FeishuEventSigner.sign(encrypt_key, body, timestamp=ts, nonce=nonce)
        self.assertEqual((got_ts, got_nonce, got_sig), (ts, nonce, expected))

        cache = ReplayWindowCache(ttl_seconds=60)
        ok = FeishuEventSigner.verify(encrypt_key, body, ts, nonce, got_sig, now=1700000010, replay_cache=cache)
        self.assertTrue(ok.ok)

        replay = FeishuEventSigner.verify(encrypt_key, body, ts, nonce, got_sig, now=1700000011, replay_cache=cache)
        self.assertFalse(replay.ok)
        self.assertEqual(replay.reason, "replay_detected")

        tampered = FeishuEventSigner.verify(encrypt_key, body + b"!", ts, "nonce-fresh", got_sig, now=1700000011)
        self.assertFalse(tampered.ok)
        self.assertEqual(tampered.reason, "signature_mismatch")

        missing_nonce = FeishuEventSigner.verify(encrypt_key, body, ts, "", got_sig, now=1700000011)
        self.assertFalse(missing_nonce.ok)
        self.assertEqual(missing_nonce.reason, "missing_nonce")

    def test_dingtalk_golden_vector_url_builder_and_skew(self) -> None:
        secret = "unit-test-dingtalk-secret"
        ts_ms = "1700000000123"
        raw_b64 = base64.b64encode(
            hmac.new(
                secret.encode("utf-8"),
                f"{ts_ms}\n{secret}".encode("utf-8"),
                digestmod=hashlib.sha256,
            ).digest()
        ).decode("utf-8")
        expected_encoded = quote_plus(raw_b64)

        got_ts, got_enc, got_raw = DingTalkBotSigner.sign(secret, timestamp_ms=ts_ms)
        self.assertEqual((got_ts, got_enc, got_raw), (ts_ms, expected_encoded, raw_b64))

        url, _, _ = DingTalkBotSigner.build_url(
            "https://oapi.dingtalk.com/robot/send?access_token=demo&timestamp=1&sign=old",
            secret,
            timestamp_ms=ts_ms,
        )
        self.assertIn("access_token=demo", url)
        self.assertNotIn("sign=old", url)
        self.assertIn(f"timestamp={ts_ms}&sign={expected_encoded}", url)

        ok_enc = DingTalkBotSigner.verify(secret, ts_ms, expected_encoded, raw_url_encoded=True, now=1700000010.0)
        ok_raw = DingTalkBotSigner.verify(secret, ts_ms, raw_b64, raw_url_encoded=False, now=1700000010.0)
        skew = DingTalkBotSigner.verify(secret, ts_ms, expected_encoded, raw_url_encoded=True, now=1700000500.0)
        self.assertTrue(ok_enc.ok)
        self.assertTrue(ok_raw.ok)
        self.assertFalse(skew.ok)
        self.assertEqual(skew.reason, "timestamp_skew")

    def test_wecom_generic_hmac_golden_vector_and_replay_ttl(self) -> None:
        self.assertIs(GenericHmacSigner, WeComHmacSigner)
        secret = "unit-test-wecom-secret"
        ts = "1700000000"
        nonce = "wc-nonce-01"
        body = '{"msgtype":"markdown","content":"测试"}'.encode("utf-8")
        expected = hmac.new(
            secret.encode("utf-8"),
            f"{ts}.{nonce}.".encode("utf-8") + body,
            digestmod=hashlib.sha256,
        ).hexdigest()

        hdrs, got_ts, got_nonce, got_sig = WeComHmacSigner.headers(secret, body, timestamp=ts, nonce=nonce)
        self.assertEqual((got_ts, got_nonce, got_sig), (ts, nonce, expected))

        cache = ReplayWindowCache(ttl_seconds=10, max_entries=2)
        first = verify_request("wecom", hdrs, body, secret, now=1700000000, replay_cache=cache)
        dup = verify_request("wecom", hdrs, body, secret, now=1700000005, replay_cache=cache)
        after_ttl = verify_request("wecom", hdrs, body, secret, now=1700000011, replay_cache=cache)
        self.assertTrue(first.ok)
        self.assertFalse(dup.ok)
        self.assertEqual(dup.reason, "replay_detected")
        self.assertTrue(after_ttl.ok)

        # Verify bounded eviction on max_entries=2.
        self.assertTrue(cache.check_and_record("k1", now=1700000012))
        self.assertTrue(cache.check_and_record("k2", now=1700000013))
        self.assertEqual(len(cache), 2)
        self.assertFalse(cache.check_and_record("k1", now=1700000014))

        fp = mask_secret_fingerprint(secret)
        self.assertTrue(fp.startswith("sha256:"))
        self.assertNotIn(secret, fp)


class TestCardsAndPii(unittest.TestCase):
    def test_compile_all_cards_and_validate_schemas(self) -> None:
        for name, card in sample_cards().items():
            compiled = compile_all(card, redact_pii=True)
            for plat, payload in compiled.items():
                errors = validate_compiled_schema(plat, payload)
                self.assertEqual(errors, [], f"{name}/{plat} invalid: {errors}")

        # Verify specific native shapes.
        approval = sample_cards()["approval"]
        wc = compile_card(approval, "wecom")
        self.assertEqual(wc["msgtype"], "template_card")
        self.assertEqual(wc["template_card"]["card_type"], "button_interaction")
        self.assertEqual(len(wc["template_card"]["button_list"]), 2)

        dt_md = compile_card(sample_cards()["report"], "dingtalk", mode="markdown")
        self.assertEqual(dt_md["msgtype"], "markdown")

        wc_md = compile_card(sample_cards()["alert"], "wecom", mode="markdown")
        self.assertEqual(wc_md["msgtype"], "markdown")

        # WeCom horizontal_content_list caps at 6 items.
        many_fields = tuple(CardField(f"k{i}", f"v{i}") for i in range(9))
        big_alert = AlertCard(title="many", summary="sum", fields=many_fields)
        wc_big = compile_card(big_alert, "wecom")
        self.assertEqual(len(wc_big["template_card"]["horizontal_content_list"]), 6)

    def test_action_url_rejects_dangerous_schemes(self) -> None:
        self.assertEqual(validate_action_url("https://example.com/ok"), "https://example.com/ok")
        for bad in ("javascript:alert(1)", "data:text/html,<script>alert(1)</script>", "vbscript:msgbox(1)", "ftp://host/file"):
            with self.assertRaises(ValueError):
                CardAction("bad", bad)
            with self.assertRaises(ValueError):
                ApprovalCard(title="t", summary="s", approve_url=bad)

    def test_pii_masking_and_non_mutation(self) -> None:
        sample = (
            "手机13800138000 身份证110101199001011234 邮箱alice.ops@example.com "
            "排查token=demo_placeholder_tok_9876。Bearer fake_bearer_value_12345 "
            "银行卡6222021234567890123 内网10.24.18.42 工单ID-42"
        )
        stats: dict[str, int] = {}
        masked_no_ip = mask_pii(sample, mask_ips=False, stats=stats)
        self.assertIn("138****8000", masked_no_ip)
        self.assertNotIn("13800138000", masked_no_ip)
        self.assertIn("110101***********4", masked_no_ip)
        self.assertNotIn("110101199001011234", masked_no_ip)
        self.assertIn("a***@example.com", masked_no_ip)
        self.assertNotIn("alice.ops@example.com", masked_no_ip)
        self.assertIn("token=***REDACTED***。", masked_no_ip)
        self.assertNotIn("demo_placeholder_tok_9876", masked_no_ip)
        self.assertIn("Bearer ***REDACTED***", masked_no_ip)
        self.assertNotIn("fake_bearer_value_12345", masked_no_ip)
        self.assertIn("6222********0123", masked_no_ip)
        self.assertIn("10.24.18.42", masked_no_ip)
        self.assertIn("ID-42", masked_no_ip)
        self.assertEqual(stats.get("cn_phone"), 1)
        self.assertEqual(stats.get("cn_id"), 1)
        self.assertEqual(stats.get("email"), 1)
        self.assertEqual(stats.get("bearer"), 1)
        self.assertEqual(stats.get("secret_kv"), 1)

        masked_with_ip = mask_pii(sample, mask_ips=True)
        self.assertIn("10.24.*.*", masked_with_ip)
        self.assertNotIn("10.24.18.42", masked_with_ip)

        raw_obj = {"title": "Contact 13800138000", "nested": ["bob@example.com"]}
        cleaned, counts = scrub_payload(raw_obj)
        self.assertEqual(raw_obj["title"], "Contact 13800138000")
        self.assertEqual(cleaned["title"], "Contact 138****8000")
        self.assertEqual(cleaned["nested"], ["b***@example.com"])
        self.assertEqual(counts, {"cn_phone": 1, "email": 1})


class TestDispatcherAndLoopback(unittest.TestCase):
    def test_circuit_breaker_transitions(self) -> None:
        cb = CircuitBreaker(failure_threshold=2, recovery_timeout=5.0)
        self.assertTrue(cb.allow_request("wecom", now=100.0))
        cb.record_failure("wecom", now=100.0)
        self.assertTrue(cb.allow_request("wecom", now=101.0))
        cb.record_failure("wecom", now=101.0)
        self.assertEqual(cb.snapshot("wecom")["wecom"].state, "open")
        self.assertFalse(cb.allow_request("wecom", now=104.0))
        # Half-open allows exactly one probe after recovery timeout.
        self.assertTrue(cb.allow_request("wecom", now=106.5))
        self.assertFalse(cb.allow_request("wecom", now=106.6))
        cb.record_success("wecom")
        self.assertEqual(cb.snapshot("wecom")["wecom"].state, "closed")

    def test_outbox_wal_dedup_retry_business_errors_dlq_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "outbox.db"
            responses = [
                (503, "busy"),
                (200, json.dumps({"errcode": 45009, "errmsg": "rate limited"})),
                (200, json.dumps({"errcode": 0, "errmsg": "ok"})),
                (200, json.dumps({"errcode": 40001, "errmsg": "invalid secret"})),
            ]
            seen_nonces: list[str] = []

            def fake_transport(signed, _timeout):
                seen_nonces.append(signed.nonce)
                return responses.pop(0)

            with OutboxDispatcher(
                db_path,
                secrets={"wecom": "test-wecom-secret"},
                max_attempts=3,
                base_backoff_seconds=1.0,
                failure_threshold=5,
                transport=fake_transport,
            ) as dispatcher:
                self.assertEqual(dispatcher.journal_mode(), "wal")

                r1 = dispatcher.enqueue(
                    "wecom",
                    "http://127.0.0.1:9999/webhook/wecom",
                    {"msgtype": "text", "text": {"content": "hello"}},
                    idempotency_key="k-1",
                    now=1000.0,
                )
                r2 = dispatcher.enqueue(
                    "wecom",
                    "http://127.0.0.1:9999/webhook/wecom",
                    {"msgtype": "text", "text": {"content": "hello"}},
                    idempotency_key="k-1",
                    now=1000.0,
                )
                self.assertFalse(r1.deduplicated)
                self.assertTrue(r2.deduplicated)
                self.assertEqual(r1.row_id, r2.row_id)

                # Attempt 1: HTTP 503 -> retry at t+1s
                s1 = dispatcher.dispatch_due(now=1000.0)
                self.assertEqual((s1.sent, s1.retried, s1.dlq), (0, 1, 0))
                # Not due yet at t+0.5s
                self.assertEqual(dispatcher.dispatch_due(now=1000.5).processed, 0)
                # Attempt 2: HTTP 200 w/ transient WeCom 45009 -> retry at t+3s (2s backoff)
                s2 = dispatcher.dispatch_due(now=1001.0)
                self.assertEqual((s2.sent, s2.retried, s2.dlq), (0, 1, 0))
                # Attempt 3: HTTP 200 ok -> sent with distinct nonces per attempt
                s3 = dispatcher.dispatch_due(now=1003.0)
                self.assertEqual((s3.sent, s3.retried, s3.dlq), (1, 0, 0))
                self.assertEqual(len(set(seen_nonces)), 3)

                # Non-retryable platform error routes straight to DLQ on attempt 1.
                bad_res = dispatcher.enqueue(
                    "wecom",
                    "http://127.0.0.1:9999/webhook/wecom",
                    {"msgtype": "text", "text": {"content": "bad"}},
                    idempotency_key="k-bad",
                    now=1010.0,
                )
                s4 = dispatcher.dispatch_due(now=1010.0)
                self.assertEqual(s4.dlq, 1)
                self.assertEqual(len(dispatcher.list_dlq()), 1)

                # Manual replay succeeds after upstream recovers.
                responses.append((200, json.dumps({"errcode": 0, "errmsg": "ok"})))
                replayed = dispatcher.replay_dlq(idempotency_key=bad_res.idempotency_key, now=1020.0)
                self.assertEqual(replayed, 1)
                s5 = dispatcher.dispatch_due(now=1020.0)
                self.assertEqual(s5.sent, 1)
                self.assertEqual(len(dispatcher.list_dlq()), 0)

                attempts = dispatcher.list_attempts()
                self.assertEqual(len(attempts), 5)
                for row in attempts:
                    self.assertTrue(str(row["secret_fingerprint"]).startswith("sha256:"))

    def test_live_loopback_multi_platform_delivery_and_attacks(self) -> None:
        secrets = {
            "feishu-bot": "live-feishu-bot-key",
            "feishu-event": "live-feishu-event-key",
            "dingtalk": "live-dingtalk-key",
            "wecom": "live-wecom-key",
        }
        with tempfile.TemporaryDirectory() as tmp, FlakyMultiPlatformMock(secrets=secrets) as mock:
            db_path = Path(tmp) / "live.db"
            mock.fail_next("dingtalk", count=2, status=503)
            with OutboxDispatcher(
                db_path,
                secrets=secrets,
                max_attempts=3,
                base_backoff_seconds=0.01,
                max_backoff_seconds=0.05,
                failure_threshold=2,
                recovery_timeout=0.03,
            ) as dispatcher:
                cards = sample_cards()
                for card_name, card in cards.items():
                    for plat in ("feishu-bot", "dingtalk", "wecom"):
                        dispatcher.enqueue(plat, mock.url_for(plat), card, idempotency_key=f"{card_name}-{plat}", redact_pii=True)
                summary = dispatcher.drain(max_rounds=10, max_sleep_seconds=0.05)
                self.assertEqual(summary.sent, 9)
                self.assertEqual(dispatcher.stats()["by_status"]["dlq"], 0)

                # Confirm PII scrubbed before leaving host.
                for ev in mock.accepted_events():
                    serialized = json.dumps(ev["payload"], ensure_ascii=False)
                    self.assertNotIn("13800138000", serialized)
                    self.assertNotIn("alice.ops@example.com", serialized)

                # Live Feishu Event Callback v2 signed delivery + replay rejection.
                signed_ev = sign_request(
                    "feishu-event",
                    mock.url_for("feishu-event"),
                    {"schema": "2.0", "event": {"text": "ping"}},
                    secrets["feishu-event"],
                    nonce="live-ev-nonce-1",
                )
                st_ok, body_ok = _http_call("POST", signed_ev.url, signed_ev.body_bytes, signed_ev.headers)
                self.assertEqual(st_ok, 200)
                self.assertEqual(json.loads(body_ok)["code"], 0)

                st_rep, body_rep = _http_call("POST", signed_ev.url, signed_ev.body_bytes, signed_ev.headers)
                self.assertEqual(st_rep, 403)
                self.assertEqual(json.loads(body_rep)["msg"], "replay_detected")

    def test_drain_waits_for_open_circuit_recovery_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1) Exact high-res-timer scenario: base_backoff (0.02s) < recovery_timeout (0.05s).
            clock = [1000.0]
            sleeps: list[float] = []
            responses = [
                (503, "busy"),
                (503, "busy"),
                (200, json.dumps({"errcode": 0, "errmsg": "ok"})),
                (200, json.dumps({"errcode": 0, "errmsg": "ok"})),
                (200, json.dumps({"errcode": 0, "errmsg": "ok"})),
            ]

            def fake_time() -> float:
                return clock[0]

            def fake_sleep(dt: float) -> None:
                sleeps.append(round(dt, 6))
                clock[0] += dt

            def fake_transport(_signed, _timeout):
                return responses.pop(0)

            with umock.patch("botkit.dispatcher.time.time", side_effect=fake_time):
                with OutboxDispatcher(
                    Path(tmp) / "race.db",
                    secrets={"dingtalk": "test-dt-secret"},
                    max_attempts=3,
                    base_backoff_seconds=0.02,
                    max_backoff_seconds=0.1,
                    failure_threshold=2,
                    recovery_timeout=0.05,
                    transport=fake_transport,
                ) as dispatcher:
                    for idx in range(3):
                        dispatcher.enqueue(
                            "dingtalk",
                            "http://127.0.0.1:9999/webhook/dingtalk",
                            {"msgtype": "text", "text": {"content": f"m{idx}"}},
                            idempotency_key=f"dt-{idx}",
                        )
                    summary = dispatcher.drain(max_rounds=10, sleep_fn=fake_sleep, max_sleep_seconds=0.1)
                    self.assertEqual(summary.sent, 3)
                    self.assertEqual(summary.skipped_circuit_open, 1)
                    self.assertEqual(sleeps, [0.05])
                    self.assertEqual(dispatcher.stats()["by_status"]["pending"], 0)
                    self.assertEqual(dispatcher.stats()["by_status"]["dlq"], 0)

            # 2) Long open-circuit timeout beyond max_sleep_seconds breaks without spinning.
            clock2 = [2000.0]
            sleeps2: list[float] = []
            with umock.patch("botkit.dispatcher.time.time", side_effect=lambda: clock2[0]):
                with OutboxDispatcher(
                    Path(tmp) / "long_cb.db",
                    secrets={"dingtalk": "test-dt-secret"},
                    max_attempts=3,
                    base_backoff_seconds=0.02,
                    failure_threshold=1,
                    recovery_timeout=10.0,
                    transport=lambda _s, _t: (503, "down"),
                ) as dispatcher:
                    dispatcher.enqueue(
                        "dingtalk",
                        "http://127.0.0.1:9999/webhook/dingtalk",
                        {"msgtype": "text", "text": {"content": "only"}},
                        idempotency_key="dt-long-1",
                    )
                    # Force circuit already open so round 1 processes 0 and skips 1.
                    dispatcher.circuit_breaker.record_failure("dingtalk", now=clock2[0])
                    summary2 = dispatcher.drain(
                        max_rounds=5,
                        sleep_fn=lambda dt: sleeps2.append(dt),
                        max_sleep_seconds=0.1,
                    )
                    self.assertEqual(summary2.processed, 0)
                    self.assertEqual(summary2.skipped_circuit_open, 1)
                    self.assertEqual(sleeps2, [])
                    self.assertEqual(summary2.rounds, 1)


class TestPreviewCliAndXss(unittest.TestCase):
    def test_preview_zero_cdn_and_xss_escape(self) -> None:
        xss_title = '</script><script>alert("xss")</script>'
        xss_summary = '"><img src=x onerror=alert(1)> & \'quotes\''
        evil_card = AlertCard(
            title=xss_title,
            summary=xss_summary,
            severity="critical",
            fields=(CardField("k<1>", "<script>evil()</script>"),),
            actions=(CardAction("btn", "https://example.com/safe"),),
        )
        evil_report = {
            "outbox_stats": {
                "journal_mode": "wal",
                "total_attempts": 1,
                "by_status": {"sent": 1, "dlq": 0},
                "circuit_breakers": {"wecom": {"state": "<img src=x onerror=alert(2)>"}},
            },
            "deduplicated_count": 0,
            "dlq_replayed": 0,
            "security_checks": [
                {
                    "case": "<script>alert(3)</script>",
                    "platform": "wecom",
                    "expected": "403",
                    "actual": "403",
                    "passed": True,
                }
            ],
        }
        html_doc = render_preview_html({"evil": evil_card}, demo_report=evil_report, live_mode=True)
        assert_zero_cdn(html_doc)
        self.assertNotIn("<script>alert(", html_doc)
        self.assertNotIn("<img src=x", html_doc)
        self.assertNotIn("</script><script>", html_doc)
        self.assertIn("\\u003c/script\\u003e", html_doc)
        self.assertIn("&lt;script&gt;alert(3)&lt;/script&gt;", html_doc)

        with self.assertRaises(AssertionError):
            assert_zero_cdn('<script src="https://cdn.example.com/app.js"></script>')

    def test_debug_server_endpoints(self) -> None:
        server = create_debug_server(host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address[:2]
            base = f"http://{host}:{port}"

            st, page = _http_call("GET", f"{base}/")
            self.assertEqual(st, 200)
            assert_zero_cdn(page)

            st, health = _http_call("GET", f"{base}/api/health")
            self.assertEqual(st, 200)
            self.assertTrue(json.loads(health)["ok"])

            st, signed_raw = _http_call(
                "POST",
                f"{base}/api/sign",
                json.dumps({"platform": "wecom", "secret": "dbg-key", "body": '{"a":1}'}).encode("utf-8"),
                {"Content-Type": "application/json"},
            )
            self.assertEqual(st, 200)
            signed = json.loads(signed_raw)
            self.assertTrue(signed["ok"])

            st, ver_raw = _http_call(
                "POST",
                f"{base}/api/verify",
                json.dumps({**signed, "secret": "dbg-key", "body": '{"a":1}'}).encode("utf-8"),
                {"Content-Type": "application/json"},
            )
            self.assertEqual(st, 200)
            self.assertTrue(json.loads(ver_raw)["ok"])

            st_bad, ver_bad = _http_call(
                "POST",
                f"{base}/api/verify",
                json.dumps({**signed, "secret": "dbg-key", "body": '{"a":2}'}).encode("utf-8"),
                {"Content-Type": "application/json"},
            )
            self.assertEqual(st_bad, 403)
            self.assertFalse(json.loads(ver_bad)["ok"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)

    def test_cli_demo_and_verify_sig(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            report = run_demo(out_dir=out_dir, redact_pii=True)
            self.assertTrue(report["all_security_checks_passed"])
            self.assertTrue(report["all_messages_sent"])
            self.assertEqual(report["deduplicated_count"], 1)
            self.assertEqual(report["circuit_state_during_outage"], "open")
            self.assertEqual(report["dlq_before_replay"], 1)
            self.assertEqual(report["dlq_replayed"], 1)
            self.assertTrue((out_dir / "demo_report.json").exists())
            preview_html = (out_dir / "preview.html").read_text(encoding="utf-8")
            assert_zero_cdn(preview_html)

        ts, nonce, sig = WeComHmacSigner.sign("cli-sec", b"hello", timestamp=1700000000, nonce="n1")
        buf_ok = io.StringIO()
        with redirect_stdout(buf_ok):
            rc_ok = cli_main([
                "verify-sig",
                "--platform", "wecom",
                "--secret", "cli-sec",
                "--timestamp", ts,
                "--nonce", nonce,
                "--signature", sig,
                "--body", "hello",
                "--now", "1700000005",
            ])
        self.assertEqual(rc_ok, 0)
        self.assertTrue(json.loads(buf_ok.getvalue())["ok"])

        buf_bad = io.StringIO()
        with redirect_stdout(buf_bad):
            rc_bad = cli_main([
                "verify-sig",
                "--platform", "wecom",
                "--secret", "cli-sec",
                "--timestamp", ts,
                "--nonce", nonce,
                "--signature", "0" * 64,
                "--body", "hello",
                "--now", "1700000005",
            ])
        self.assertEqual(rc_bad, 2)
        self.assertFalse(json.loads(buf_bad.getvalue())["ok"])


if __name__ == "__main__":
    unittest.main()
