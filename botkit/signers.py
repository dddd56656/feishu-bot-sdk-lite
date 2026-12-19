"""Exact multi-platform webhook signing, verification, and replay defense.

Pure Python 3.10+ stdlib implementation covering:
1. Feishu v2 custom bot (`timestamp + "\\n" + secret` HMAC-SHA256 key, Base64).
2. Feishu v2 event callback (`X-Lark-Signature`: SHA-256 hex of
   `timestamp + nonce + encrypt_key + raw_body`).
3. DingTalk custom robot (HMAC-SHA256 with `secret` over
   `f"{timestamp_ms}\\n{secret}"`, Base64 + `urllib.parse.quote_plus`).
4. WeCom enhanced / generic HMAC webhook (`X-Timestamp`, `X-Nonce`,
   `X-Signature` = lowercase hex HMAC-SHA256 over `f"{ts}.{nonce}." + body`).
   Note: Native WeCom group robot webhooks authenticate solely via a `?key=`
   query parameter; this signer layers standard HMAC + nonce replay protection
   on top for gateway-to-receiver hops.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import secrets
import threading
import time
from typing import Any, Mapping
from urllib.parse import parse_qsl, quote_plus, urlencode, urlsplit, urlunsplit

DEFAULT_MAX_SKEW_SECONDS = 300
DEFAULT_REPLAY_TTL_SECONDS = 300
DEFAULT_REPLAY_MAX_ENTRIES = 10_000


class SignatureError(ValueError):
    """Base error for invalid webhook signatures."""


class TimestampSkewError(SignatureError):
    """Raised when a webhook timestamp is missing, malformed, or out of window."""


class ReplayDetectedError(SignatureError):
    """Raised when a webhook nonce or message digest has already been seen."""


@dataclass(frozen=True)
class VerifyResult:
    """Structured result returned by all webhook verification helpers."""

    ok: bool
    platform: str
    reason: str
    timestamp: int | None = None
    nonce: str = ""
    replay_key: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "platform": self.platform,
            "reason": self.reason,
            "timestamp": self.timestamp,
            "nonce": self.nonce,
            "replay_key": self.replay_key,
        }


@dataclass(frozen=True)
class SignedRequest:
    """Fully signed outbound HTTP webhook request."""

    platform: str
    url: str
    headers: dict[str, str]
    body_bytes: bytes
    timestamp: str
    nonce: str
    signature: str
    secret_fingerprint: str = field(default="")


def mask_secret_fingerprint(secret: str) -> str:
    """Return a non-reversible short fingerprint suitable for logs and reports."""
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]
    return f"sha256:{digest}"


def _get_header(headers: Mapping[str, str] | None, name: str) -> str:
    if not headers:
        return ""
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return str(value)
    return ""


def _parse_strict_int(raw: Any) -> int | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if raw >= 0 else None
    if not isinstance(raw, str):
        return None
    if not raw or not raw.isascii() or not raw.isdigit():
        return None
    return int(raw)


def _to_bytes(body: bytes | str | None) -> bytes:
    if body is None:
        return b""
    if isinstance(body, bytes):
        return body
    return body.encode("utf-8")


def _body_digest_short(raw_body: bytes) -> str:
    return hashlib.sha256(raw_body).hexdigest()[:16]


def validate_timestamp_skew(
    raw_timestamp: Any,
    *,
    unit: str = "seconds",
    max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS,
    now: float | None = None,
) -> tuple[bool, int | None, str]:
    """Validate an integer epoch timestamp against `[now - skew, now + skew]`.

    Args:
        raw_timestamp: Epoch timestamp as ASCII digit string or non-negative int.
        unit: `"seconds"` or `"milliseconds"`.
        max_skew_seconds: Allowed absolute clock drift in seconds.
        now: Optional epoch seconds override for deterministic tests.
    """
    ts = _parse_strict_int(raw_timestamp)
    if ts is None:
        return False, None, "invalid_timestamp"
    if max_skew_seconds < 0:
        raise ValueError("max_skew_seconds must be >= 0")

    current = time.time() if now is None else float(now)
    if unit == "milliseconds":
        ts_seconds = ts / 1000.0
    elif unit == "seconds":
        ts_seconds = float(ts)
    else:
        raise ValueError(f"Unsupported timestamp unit: {unit!r}")

    if abs(current - ts_seconds) > max_skew_seconds:
        return False, ts, "timestamp_skew"
    return True, ts, "ok"


class ReplayWindowCache:
    """Thread-safe bounded TTL cache rejecting replayed nonces/message keys."""

    def __init__(
        self,
        ttl_seconds: float = DEFAULT_REPLAY_TTL_SECONDS,
        max_entries: int = DEFAULT_REPLAY_MAX_ENTRIES,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")
        if max_entries <= 0:
            raise ValueError("max_entries must be > 0")
        self.ttl_seconds = float(ttl_seconds)
        self.max_entries = int(max_entries)
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, float] = OrderedDict()

    def _prune_unlocked(self, current: float) -> int:
        cutoff = current - self.ttl_seconds
        removed = 0
        while self._entries:
            oldest_key, seen_at = next(iter(self._entries.items()))
            if seen_at <= cutoff:
                self._entries.popitem(last=False)
                removed += 1
            else:
                break
        return removed

    def prune(self, *, now: float | None = None) -> int:
        """Evict expired entries and return how many were removed."""
        current = time.time() if now is None else float(now)
        with self._lock:
            return self._prune_unlocked(current)

    def check_and_record(self, key: str, *, now: float | None = None) -> bool:
        """Record `key` if unseen inside TTL window.

        Returns:
            True if `key` is fresh and newly recorded; False if replay detected.
        """
        if not key:
            return False
        current = time.time() if now is None else float(now)
        with self._lock:
            self._prune_unlocked(current)
            if key in self._entries:
                return False
            while len(self._entries) >= self.max_entries:
                self._entries.popitem(last=False)
            self._entries[key] = current
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


class FeishuBotSigner:
    """Feishu v2 custom bot webhook signer (HMAC-SHA256 Base64).

    Official spec:
        string_to_sign = f"{timestamp}\\n{secret}"
        hmac_code = hmac.new(string_to_sign.encode("utf-8"), b"", hashlib.sha256).digest()
        sign = base64.b64encode(hmac_code).decode("utf-8")
    """

    platform = "feishu-bot"

    @staticmethod
    def sign(secret: str, timestamp: int | str | None = None) -> tuple[str, str]:
        if not secret:
            raise ValueError("secret must be non-empty")
        ts = str(int(time.time())) if timestamp is None else str(timestamp)
        if _parse_strict_int(ts) is None:
            raise ValueError("timestamp must be a non-negative integer epoch in seconds")
        string_to_sign = f"{ts}\n{secret}"
        digest = hmac.new(string_to_sign.encode("utf-8"), b"", digestmod=hashlib.sha256).digest()
        return ts, base64.b64encode(digest).decode("utf-8")

    @classmethod
    def attach_to_payload(
        cls,
        payload: Mapping[str, Any],
        secret: str,
        *,
        timestamp: int | str | None = None,
    ) -> tuple[dict[str, Any], str, str]:
        ts, sig = cls.sign(secret, timestamp=timestamp)
        enriched = dict(payload)
        enriched["timestamp"] = ts
        enriched["sign"] = sig
        return enriched, ts, sig

    @classmethod
    def verify(
        cls,
        secret: str,
        timestamp: Any,
        signature: str,
        *,
        body: bytes | str | None = None,
        max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS,
        now: float | None = None,
        replay_cache: ReplayWindowCache | None = None,
        replay_key: str | None = None,
    ) -> VerifyResult:
        if not secret:
            return VerifyResult(False, cls.platform, "missing_secret")
        if not signature:
            return VerifyResult(False, cls.platform, "missing_signature")

        ok_ts, ts_int, ts_reason = validate_timestamp_skew(
            timestamp,
            unit="seconds",
            max_skew_seconds=max_skew_seconds,
            now=now,
        )
        if not ok_ts or ts_int is None:
            return VerifyResult(False, cls.platform, ts_reason, timestamp=ts_int)

        _, expected = cls.sign(secret, timestamp=str(ts_int))
        if not hmac.compare_digest(expected, signature):
            return VerifyResult(False, cls.platform, "signature_mismatch", timestamp=ts_int)

        effective_key = ""
        if replay_cache is not None:
            if replay_key is not None:
                effective_key = replay_key
            elif body is not None:
                # Feishu custom bot HMAC covers (timestamp, secret) only; include
                # body digest so two distinct messages in the same second pass
                # while exact duplicate replays are rejected.
                effective_key = f"{cls.platform}:{ts_int}:{signature}:{_body_digest_short(_to_bytes(body))}"
            else:
                effective_key = f"{cls.platform}:{ts_int}:{signature}"
            if not replay_cache.check_and_record(effective_key, now=now):
                return VerifyResult(
                    False,
                    cls.platform,
                    "replay_detected",
                    timestamp=ts_int,
                    replay_key=effective_key,
                )

        return VerifyResult(True, cls.platform, "ok", timestamp=ts_int, replay_key=effective_key)


class FeishuEventSigner:
    """Feishu v2 event callback signature verifier/signer (`X-Lark-Signature`).

    Official spec:
        bytes_to_sign = (timestamp + nonce + encrypt_key).encode("utf-8") + raw_body
        X-Lark-Signature = hashlib.sha256(bytes_to_sign).hexdigest()
    """

    platform = "feishu-event"
    HEADER_TIMESTAMP = "X-Lark-Request-Timestamp"
    HEADER_NONCE = "X-Lark-Request-Nonce"
    HEADER_SIGNATURE = "X-Lark-Signature"

    @staticmethod
    def sign(
        encrypt_key: str,
        raw_body: bytes | str,
        *,
        timestamp: int | str | None = None,
        nonce: str | None = None,
    ) -> tuple[str, str, str]:
        if not encrypt_key:
            raise ValueError("encrypt_key must be non-empty")
        ts = str(int(time.time())) if timestamp is None else str(timestamp)
        if _parse_strict_int(ts) is None:
            raise ValueError("timestamp must be a non-negative integer epoch in seconds")
        nonce_val = secrets.token_hex(12) if nonce is None else nonce
        if not nonce_val:
            raise ValueError("nonce must be non-empty")
        prefix = f"{ts}{nonce_val}{encrypt_key}".encode("utf-8")
        signature = hashlib.sha256(prefix + _to_bytes(raw_body)).hexdigest()
        return ts, nonce_val, signature

    @classmethod
    def headers(
        cls,
        encrypt_key: str,
        raw_body: bytes | str,
        *,
        timestamp: int | str | None = None,
        nonce: str | None = None,
    ) -> tuple[dict[str, str], str, str, str]:
        ts, nonce_val, sig = cls.sign(encrypt_key, raw_body, timestamp=timestamp, nonce=nonce)
        hdrs = {
            cls.HEADER_TIMESTAMP: ts,
            cls.HEADER_NONCE: nonce_val,
            cls.HEADER_SIGNATURE: sig,
        }
        return hdrs, ts, nonce_val, sig

    @classmethod
    def verify(
        cls,
        encrypt_key: str,
        raw_body: bytes | str,
        timestamp: Any,
        nonce: str,
        signature: str,
        *,
        max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS,
        now: float | None = None,
        replay_cache: ReplayWindowCache | None = None,
    ) -> VerifyResult:
        if not encrypt_key:
            return VerifyResult(False, cls.platform, "missing_secret")
        if not nonce:
            return VerifyResult(False, cls.platform, "missing_nonce")
        if not signature:
            return VerifyResult(False, cls.platform, "missing_signature")

        ok_ts, ts_int, ts_reason = validate_timestamp_skew(
            timestamp,
            unit="seconds",
            max_skew_seconds=max_skew_seconds,
            now=now,
        )
        if not ok_ts or ts_int is None:
            return VerifyResult(False, cls.platform, ts_reason, timestamp=ts_int, nonce=nonce)

        _, _, expected = cls.sign(encrypt_key, raw_body, timestamp=str(ts_int), nonce=nonce)
        if not hmac.compare_digest(expected, signature):
            return VerifyResult(
                False,
                cls.platform,
                "signature_mismatch",
                timestamp=ts_int,
                nonce=nonce,
            )

        effective_key = ""
        if replay_cache is not None:
            effective_key = f"{cls.platform}:{nonce}"
            if not replay_cache.check_and_record(effective_key, now=now):
                return VerifyResult(
                    False,
                    cls.platform,
                    "replay_detected",
                    timestamp=ts_int,
                    nonce=nonce,
                    replay_key=effective_key,
                )

        return VerifyResult(
            True,
            cls.platform,
            "ok",
            timestamp=ts_int,
            nonce=nonce,
            replay_key=effective_key,
        )


class DingTalkBotSigner:
    """DingTalk custom robot signer (HMAC-SHA256 Base64 + URL quote_plus).

    Official spec:
        timestamp = str(round(time.time() * 1000))
        string_to_sign = f"{timestamp}\\n{secret}"
        hmac_code = hmac.new(secret.encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha256).digest()
        sign = urllib.parse.quote_plus(base64.b64encode(hmac_code).decode("utf-8"))
    """

    platform = "dingtalk"

    @staticmethod
    def sign(secret: str, timestamp_ms: int | str | None = None) -> tuple[str, str, str]:
        """Return `(timestamp_ms, url_encoded_sign, raw_base64_sign)`."""
        if not secret:
            raise ValueError("secret must be non-empty")
        ts = str(int(time.time() * 1000)) if timestamp_ms is None else str(timestamp_ms)
        if _parse_strict_int(ts) is None:
            raise ValueError("timestamp_ms must be a non-negative integer epoch in milliseconds")
        string_to_sign = f"{ts}\n{secret}"
        digest = hmac.new(
            secret.encode("utf-8"),
            string_to_sign.encode("utf-8"),
            digestmod=hashlib.sha256,
        ).digest()
        raw_b64 = base64.b64encode(digest).decode("utf-8")
        encoded = quote_plus(raw_b64)
        return ts, encoded, raw_b64

    @classmethod
    def build_url(
        cls,
        base_url: str,
        secret: str,
        *,
        timestamp_ms: int | str | None = None,
    ) -> tuple[str, str, str]:
        """Append signed `timestamp` and `sign` query params without duplicating them."""
        ts, encoded_sign, _ = cls.sign(secret, timestamp_ms=timestamp_ms)
        parts = urlsplit(base_url)
        filtered = [
            (k, v)
            for k, v in parse_qsl(parts.query, keep_blank_values=True)
            if k not in {"timestamp", "sign"}
        ]
        # Append pre-encoded sign directly to avoid double percent-encoding.
        existing_query = urlencode(filtered)
        sig_query = f"timestamp={ts}&sign={encoded_sign}"
        query = f"{existing_query}&{sig_query}" if existing_query else sig_query
        signed_url = urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))
        return signed_url, ts, encoded_sign

    @classmethod
    def verify(
        cls,
        secret: str,
        timestamp_ms: Any,
        signature: str,
        *,
        raw_url_encoded: bool = True,
        body: bytes | str | None = None,
        max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS,
        now: float | None = None,
        replay_cache: ReplayWindowCache | None = None,
        replay_key: str | None = None,
    ) -> VerifyResult:
        if not secret:
            return VerifyResult(False, cls.platform, "missing_secret")
        if not signature:
            return VerifyResult(False, cls.platform, "missing_signature")

        ok_ts, ts_int, ts_reason = validate_timestamp_skew(
            timestamp_ms,
            unit="milliseconds",
            max_skew_seconds=max_skew_seconds,
            now=now,
        )
        if not ok_ts or ts_int is None:
            return VerifyResult(False, cls.platform, ts_reason, timestamp=ts_int)

        _, expected_encoded, expected_raw = cls.sign(secret, timestamp_ms=str(ts_int))
        expected = expected_encoded if raw_url_encoded else expected_raw
        if not hmac.compare_digest(expected, signature):
            return VerifyResult(False, cls.platform, "signature_mismatch", timestamp=ts_int)

        effective_key = ""
        if replay_cache is not None:
            if replay_key is not None:
                effective_key = replay_key
            elif body is not None:
                effective_key = f"{cls.platform}:{ts_int}:{expected_raw}:{_body_digest_short(_to_bytes(body))}"
            else:
                effective_key = f"{cls.platform}:{ts_int}:{expected_raw}"
            if not replay_cache.check_and_record(effective_key, now=now):
                return VerifyResult(
                    False,
                    cls.platform,
                    "replay_detected",
                    timestamp=ts_int,
                    replay_key=effective_key,
                )

        return VerifyResult(True, cls.platform, "ok", timestamp=ts_int, replay_key=effective_key)


class WeComHmacSigner:
    """WeCom-enhanced / generic HMAC-SHA256 webhook signer.

    Note: Native WeCom group robot webhooks rely on a `?key=` URL parameter
    and do not include request-body HMAC headers. This gateway adds standard
    `X-Timestamp`, `X-Nonce`, and `X-Signature` headers for authenticated,
    replay-safe delivery between gateway and receivers.

    Canonical signing input:
        f"{timestamp}.{nonce}.".encode("utf-8") + raw_body
    Output header:
        X-Signature = HMAC-SHA256(secret, canonical).hexdigest() (lowercase)
    """

    platform = "wecom"
    HEADER_TIMESTAMP = "X-Timestamp"
    HEADER_NONCE = "X-Nonce"
    HEADER_SIGNATURE = "X-Signature"

    @staticmethod
    def sign(
        secret: str,
        raw_body: bytes | str,
        *,
        timestamp: int | str | None = None,
        nonce: str | None = None,
    ) -> tuple[str, str, str]:
        if not secret:
            raise ValueError("secret must be non-empty")
        ts = str(int(time.time())) if timestamp is None else str(timestamp)
        if _parse_strict_int(ts) is None:
            raise ValueError("timestamp must be a non-negative integer epoch in seconds")
        nonce_val = secrets.token_hex(12) if nonce is None else nonce
        if not nonce_val:
            raise ValueError("nonce must be non-empty")
        canonical = f"{ts}.{nonce_val}.".encode("utf-8") + _to_bytes(raw_body)
        signature = hmac.new(secret.encode("utf-8"), canonical, digestmod=hashlib.sha256).hexdigest()
        return ts, nonce_val, signature

    @classmethod
    def headers(
        cls,
        secret: str,
        raw_body: bytes | str,
        *,
        timestamp: int | str | None = None,
        nonce: str | None = None,
    ) -> tuple[dict[str, str], str, str, str]:
        ts, nonce_val, sig = cls.sign(secret, raw_body, timestamp=timestamp, nonce=nonce)
        hdrs = {
            cls.HEADER_TIMESTAMP: ts,
            cls.HEADER_NONCE: nonce_val,
            cls.HEADER_SIGNATURE: sig,
        }
        return hdrs, ts, nonce_val, sig

    @classmethod
    def verify(
        cls,
        secret: str,
        raw_body: bytes | str,
        timestamp: Any,
        nonce: str,
        signature: str,
        *,
        max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS,
        now: float | None = None,
        replay_cache: ReplayWindowCache | None = None,
    ) -> VerifyResult:
        if not secret:
            return VerifyResult(False, cls.platform, "missing_secret")
        if not nonce:
            return VerifyResult(False, cls.platform, "missing_nonce")
        if not signature:
            return VerifyResult(False, cls.platform, "missing_signature")

        ok_ts, ts_int, ts_reason = validate_timestamp_skew(
            timestamp,
            unit="seconds",
            max_skew_seconds=max_skew_seconds,
            now=now,
        )
        if not ok_ts or ts_int is None:
            return VerifyResult(False, cls.platform, ts_reason, timestamp=ts_int, nonce=nonce)

        _, _, expected = cls.sign(secret, raw_body, timestamp=str(ts_int), nonce=nonce)
        if not hmac.compare_digest(expected, signature):
            return VerifyResult(
                False,
                cls.platform,
                "signature_mismatch",
                timestamp=ts_int,
                nonce=nonce,
            )

        effective_key = ""
        if replay_cache is not None:
            effective_key = f"{cls.platform}:{nonce}"
            if not replay_cache.check_and_record(effective_key, now=now):
                return VerifyResult(
                    False,
                    cls.platform,
                    "replay_detected",
                    timestamp=ts_int,
                    nonce=nonce,
                    replay_key=effective_key,
                )

        return VerifyResult(
            True,
            cls.platform,
            "ok",
            timestamp=ts_int,
            nonce=nonce,
            replay_key=effective_key,
        )


GenericHmacSigner = WeComHmacSigner


def normalize_platform(platform: str) -> str:
    """Normalize user/CLI platform identifiers."""
    key = platform.strip().lower().replace("_", "-")
    aliases = {
        "feishu": "feishu-bot",
        "lark": "feishu-bot",
        "feishu-bot": "feishu-bot",
        "lark-bot": "feishu-bot",
        "feishu-event": "feishu-event",
        "lark-event": "feishu-event",
        "dingtalk": "dingtalk",
        "ding": "dingtalk",
        "wecom": "wecom",
        "wechat-work": "wecom",
        "generic": "wecom",
        "generic-hmac": "wecom",
    }
    if key not in aliases:
        raise ValueError(f"Unsupported platform: {platform!r}")
    return aliases[key]


def sign_request(
    platform: str,
    url: str,
    payload: Mapping[str, Any],
    secret: str,
    *,
    timestamp: int | str | None = None,
    nonce: str | None = None,
) -> SignedRequest:
    """Sign an outbound JSON webhook request for any supported platform."""
    norm = normalize_platform(platform)
    headers = {"Content-Type": "application/json; charset=utf-8"}
    fp = mask_secret_fingerprint(secret)

    if norm == "feishu-bot":
        enriched, ts, sig = FeishuBotSigner.attach_to_payload(payload, secret, timestamp=timestamp)
        body = json.dumps(enriched, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return SignedRequest(norm, url, headers, body, ts, "", sig, fp)

    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    if norm == "feishu-event":
        sig_headers, ts, nonce_val, sig = FeishuEventSigner.headers(
            secret, body, timestamp=timestamp, nonce=nonce
        )
        headers.update(sig_headers)
        return SignedRequest(norm, url, headers, body, ts, nonce_val, sig, fp)

    if norm == "dingtalk":
        signed_url, ts, encoded_sig = DingTalkBotSigner.build_url(
            url, secret, timestamp_ms=timestamp
        )
        return SignedRequest(norm, signed_url, headers, body, ts, "", encoded_sig, fp)

    # wecom / generic HMAC
    sig_headers, ts, nonce_val, sig = WeComHmacSigner.headers(
        secret, body, timestamp=timestamp, nonce=nonce
    )
    headers.update(sig_headers)
    return SignedRequest(norm, url, headers, body, ts, nonce_val, sig, fp)


def verify_request(
    platform: str,
    headers: Mapping[str, str] | None,
    body: bytes | str,
    secret: str,
    *,
    query_params: Mapping[str, str] | None = None,
    raw_url_encoded: bool = True,
    max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS,
    now: float | None = None,
    replay_cache: ReplayWindowCache | None = None,
) -> VerifyResult:
    """Verify an inbound HTTP webhook request across any supported platform."""
    norm = normalize_platform(platform)
    raw_body = _to_bytes(body)

    if norm == "feishu-bot":
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return VerifyResult(False, norm, "invalid_json")
        if not isinstance(parsed, Mapping):
            return VerifyResult(False, norm, "invalid_json")
        ts = parsed.get("timestamp")
        sig = str(parsed.get("sign") or "")
        return FeishuBotSigner.verify(
            secret,
            ts,
            sig,
            body=raw_body,
            max_skew_seconds=max_skew_seconds,
            now=now,
            replay_cache=replay_cache,
        )

    if norm == "feishu-event":
        ts = _get_header(headers, FeishuEventSigner.HEADER_TIMESTAMP)
        nonce = _get_header(headers, FeishuEventSigner.HEADER_NONCE)
        sig = _get_header(headers, FeishuEventSigner.HEADER_SIGNATURE)
        return FeishuEventSigner.verify(
            secret,
            raw_body,
            ts,
            nonce,
            sig,
            max_skew_seconds=max_skew_seconds,
            now=now,
            replay_cache=replay_cache,
        )

    if norm == "dingtalk":
        params = query_params or {}
        ts = params.get("timestamp")
        sig = str(params.get("sign") or "")
        return DingTalkBotSigner.verify(
            secret,
            ts,
            sig,
            raw_url_encoded=raw_url_encoded,
            body=raw_body,
            max_skew_seconds=max_skew_seconds,
            now=now,
            replay_cache=replay_cache,
        )

    ts = _get_header(headers, WeComHmacSigner.HEADER_TIMESTAMP)
    nonce = _get_header(headers, WeComHmacSigner.HEADER_NONCE)
    sig = _get_header(headers, WeComHmacSigner.HEADER_SIGNATURE)
    return WeComHmacSigner.verify(
        secret,
        raw_body,
        ts,
        nonce,
        sig,
        max_skew_seconds=max_skew_seconds,
        now=now,
        replay_cache=replay_cache,
    )
