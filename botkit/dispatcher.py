"""SQLite WAL outbox dispatcher, circuit breaker, DLQ replay, and loopback mock.

All delivery runs over pure Python 3.10+ stdlib (`sqlite3`, `urllib.request`,
`http.server.ThreadingHTTPServer`) with zero external dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Callable, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlsplit
from urllib.request import Request, urlopen

from .cards import AlertCard, ApprovalCard, CardSpec, ReportCard, compile_card, scrub_payload
from .signers import (
    DEFAULT_MAX_SKEW_SECONDS,
    DEFAULT_REPLAY_TTL_SECONDS,
    ReplayWindowCache,
    SignedRequest,
    normalize_platform,
    sign_request,
    verify_request,
)

_ALLOWED_ENDPOINT_SCHEMES = {"http", "https"}
_RETRYABLE_HTTP_STATUSES = {408, 425, 429}
_TRANSIENT_BUSINESS_CODES: dict[str, set[int]] = {
    "feishu-bot": {11232, 9499},
    "feishu-event": {11232, 9499},
    "dingtalk": {130101},
    "wecom": {45009},
}


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _validate_endpoint_url(url: str) -> str:
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() not in _ALLOWED_ENDPOINT_SCHEMES or not parsed.netloc:
        raise ValueError(f"Invalid webhook endpoint URL: {url!r}")
    return url.strip()


@dataclass(frozen=True)
class CircuitSnapshot:
    platform: str
    state: str
    consecutive_failures: int
    opened_at: float | None
    half_open_in_flight: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "state": self.state,
            "consecutive_failures": self.consecutive_failures,
            "opened_at": self.opened_at,
            "half_open_in_flight": self.half_open_in_flight,
        }


class CircuitBreaker:
    """Thread-safe per-platform circuit breaker (`closed` -> `open` -> `half_open`)."""

    def __init__(
        self,
        failure_threshold: int = 3,
        recovery_timeout: float = 10.0,
    ) -> None:
        if failure_threshold <= 0:
            raise ValueError("failure_threshold must be > 0")
        if recovery_timeout < 0:
            raise ValueError("recovery_timeout must be >= 0")
        self.failure_threshold = int(failure_threshold)
        self.recovery_timeout = float(recovery_timeout)
        self._lock = threading.Lock()
        self._states: dict[str, dict[str, Any]] = {}

    def _entry(self, platform: str) -> dict[str, Any]:
        return self._states.setdefault(
            platform,
            {
                "state": "closed",
                "consecutive_failures": 0,
                "opened_at": None,
                "half_open_in_flight": False,
            },
        )

    def allow_request(self, platform: str, *, now: float | None = None) -> bool:
        current = time.time() if now is None else float(now)
        with self._lock:
            entry = self._entry(platform)
            state = entry["state"]
            if state == "closed":
                return True
            if state == "open":
                opened_at = entry["opened_at"] or 0.0
                if current >= opened_at + self.recovery_timeout:
                    entry["state"] = "half_open"
                    entry["half_open_in_flight"] = True
                    return True
                return False
            # half_open: allow one probe at a time
            if not entry["half_open_in_flight"]:
                entry["half_open_in_flight"] = True
                return True
            return False

    def record_success(self, platform: str) -> None:
        with self._lock:
            entry = self._entry(platform)
            entry["state"] = "closed"
            entry["consecutive_failures"] = 0
            entry["opened_at"] = None
            entry["half_open_in_flight"] = False

    def record_failure(self, platform: str, *, now: float | None = None) -> None:
        current = time.time() if now is None else float(now)
        with self._lock:
            entry = self._entry(platform)
            entry["consecutive_failures"] += 1
            entry["half_open_in_flight"] = False
            if entry["state"] == "half_open" or entry["consecutive_failures"] >= self.failure_threshold:
                entry["state"] = "open"
                entry["opened_at"] = current

    def reset(self, platform: str | None = None) -> None:
        with self._lock:
            if platform is None:
                self._states.clear()
                return
            self._states[platform] = {
                "state": "closed",
                "consecutive_failures": 0,
                "opened_at": None,
                "half_open_in_flight": False,
            }

    def snapshot(self, platform: str | None = None) -> dict[str, CircuitSnapshot]:
        with self._lock:
            keys = [platform] if platform is not None else sorted(self._states.keys())
            out: dict[str, CircuitSnapshot] = {}
            for key in keys:
                entry = self._entry(key)
                out[key] = CircuitSnapshot(
                    platform=key,
                    state=entry["state"],
                    consecutive_failures=entry["consecutive_failures"],
                    opened_at=entry["opened_at"],
                    half_open_in_flight=entry["half_open_in_flight"],
                )
            return out


@dataclass(frozen=True)
class OutboxRecord:
    id: int
    idempotency_key: str
    platform: str
    endpoint_url: str
    payload: dict[str, Any]
    status: str
    attempts: int
    max_attempts: int
    next_attempt_at: float
    last_error: str | None
    last_http_status: int | None
    created_at: float
    updated_at: float
    sent_at: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "idempotency_key": self.idempotency_key,
            "platform": self.platform,
            "endpoint_url": self.endpoint_url,
            "status": self.status,
            "attempts": self.attempts,
            "max_attempts": self.max_attempts,
            "next_attempt_at": self.next_attempt_at,
            "last_error": self.last_error,
            "last_http_status": self.last_http_status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "sent_at": self.sent_at,
        }


@dataclass(frozen=True)
class EnqueueResult:
    row_id: int
    idempotency_key: str
    platform: str
    deduplicated: bool
    redaction_counts: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class DeliveryResult:
    ok: bool
    http_status: int | None
    body_text: str
    retryable: bool
    error: str = ""
    latency_ms: float = 0.0
    counts_for_circuit: bool = False


@dataclass(frozen=True)
class DispatchSummary:
    processed: int = 0
    sent: int = 0
    retried: int = 0
    dlq: int = 0
    skipped_circuit_open: int = 0
    rounds: int = 1

    def to_dict(self) -> dict[str, int]:
        return {
            "processed": self.processed,
            "sent": self.sent,
            "retried": self.retried,
            "dlq": self.dlq,
            "skipped_circuit_open": self.skipped_circuit_open,
            "rounds": self.rounds,
        }


TransportFn = Callable[[SignedRequest, float], tuple[int | None, str]]


def _default_http_transport(signed: SignedRequest, timeout_seconds: float) -> tuple[int | None, str]:
    req = Request(
        url=signed.url,
        data=signed.body_bytes,
        headers=signed.headers,
        method="POST",
    )
    try:
        with urlopen(req, timeout=timeout_seconds) as resp:
            status = getattr(resp, "status", 200)
            body = resp.read().decode("utf-8", errors="replace")
            return int(status), body
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
        return int(exc.code), body
    except (URLError, TimeoutError, OSError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def _evaluate_response(platform: str, http_status: int | None, body_text: str, latency_ms: float) -> DeliveryResult:
    if http_status is None:
        return DeliveryResult(
            ok=False,
            http_status=None,
            body_text=body_text,
            retryable=True,
            error=body_text or "network_error",
            latency_ms=latency_ms,
            counts_for_circuit=True,
        )

    if http_status >= 500 or http_status in _RETRYABLE_HTTP_STATUSES:
        return DeliveryResult(
            ok=False,
            http_status=http_status,
            body_text=body_text,
            retryable=True,
            error=f"http_{http_status}: {body_text[:200]}",
            latency_ms=latency_ms,
            counts_for_circuit=True,
        )

    if http_status >= 400:
        return DeliveryResult(
            ok=False,
            http_status=http_status,
            body_text=body_text,
            retryable=False,
            error=f"http_{http_status}: {body_text[:200]}",
            latency_ms=latency_ms,
            counts_for_circuit=False,
        )

    # HTTP 2xx: check platform-specific JSON business codes when JSON is returned.
    stripped = body_text.strip()
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, Mapping):
            code: Any = None
            msg = ""
            if platform in {"feishu-bot", "feishu-event"}:
                if "code" in data:
                    code = data["code"]
                    msg = str(data.get("msg", ""))
                elif "StatusCode" in data:
                    code = data["StatusCode"]
                    msg = str(data.get("StatusMessage", ""))
            else:
                if "errcode" in data:
                    code = data["errcode"]
                    msg = str(data.get("errmsg", ""))
            if isinstance(code, int) and not isinstance(code, bool) and code != 0:
                transient = code in _TRANSIENT_BUSINESS_CODES.get(platform, set())
                return DeliveryResult(
                    ok=False,
                    http_status=http_status,
                    body_text=body_text,
                    retryable=transient,
                    error=f"platform_code_{code}: {msg}"[:240],
                    latency_ms=latency_ms,
                    counts_for_circuit=transient,
                )

    return DeliveryResult(
        ok=True,
        http_status=http_status,
        body_text=body_text,
        retryable=False,
        error="",
        latency_ms=latency_ms,
        counts_for_circuit=False,
    )


class OutboxDispatcher:
    """Durable SQLite WAL outbox with idempotency, backoff retry, circuit breaker, and DLQ."""

    def __init__(
        self,
        db_path: str | Path,
        secrets: Mapping[str, str],
        *,
        max_attempts: int = 3,
        base_backoff_seconds: float = 0.05,
        max_backoff_seconds: float = 30.0,
        timeout_seconds: float = 5.0,
        failure_threshold: int = 3,
        recovery_timeout: float = 10.0,
        transport: TransportFn | None = None,
    ) -> None:
        if max_attempts <= 0:
            raise ValueError("max_attempts must be > 0")
        self.db_path = str(db_path)
        self._secrets: dict[str, str] = {
            normalize_platform(k): str(v) for k, v in secrets.items()
        }
        self.max_attempts = int(max_attempts)
        self.base_backoff_seconds = float(base_backoff_seconds)
        self.max_backoff_seconds = float(max_backoff_seconds)
        self.timeout_seconds = float(timeout_seconds)
        self.circuit_breaker = CircuitBreaker(
            failure_threshold=failure_threshold,
            recovery_timeout=recovery_timeout,
        )
        self._transport: TransportFn = transport or _default_http_transport
        self._lock = threading.RLock()

        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS outbox_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    platform TEXT NOT NULL,
                    endpoint_url TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('pending', 'sent', 'dlq')),
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 3,
                    next_attempt_at REAL NOT NULL,
                    last_error TEXT,
                    last_http_status INTEGER,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    sent_at REAL
                );

                CREATE INDEX IF NOT EXISTS idx_outbox_due
                    ON outbox_messages(status, next_attempt_at);

                CREATE TABLE IF NOT EXISTS delivery_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    message_id INTEGER NOT NULL,
                    attempt_no INTEGER NOT NULL,
                    platform TEXT NOT NULL,
                    http_status INTEGER,
                    ok INTEGER NOT NULL,
                    latency_ms REAL NOT NULL,
                    error TEXT,
                    secret_fingerprint TEXT NOT NULL,
                    request_timestamp TEXT NOT NULL,
                    request_nonce TEXT NOT NULL,
                    attempted_at REAL NOT NULL,
                    FOREIGN KEY(message_id) REFERENCES outbox_messages(id) ON DELETE CASCADE
                );
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "OutboxDispatcher":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def journal_mode(self) -> str:
        with self._lock:
            row = self._conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row else ""

    def _row_to_record(self, row: sqlite3.Row) -> OutboxRecord:
        return OutboxRecord(
            id=int(row["id"]),
            idempotency_key=str(row["idempotency_key"]),
            platform=str(row["platform"]),
            endpoint_url=str(row["endpoint_url"]),
            payload=json.loads(str(row["payload_json"])),
            status=str(row["status"]),
            attempts=int(row["attempts"]),
            max_attempts=int(row["max_attempts"]),
            next_attempt_at=float(row["next_attempt_at"]),
            last_error=row["last_error"],
            last_http_status=row["last_http_status"],
            created_at=float(row["created_at"]),
            updated_at=float(row["updated_at"]),
            sent_at=row["sent_at"],
        )

    def _backoff_delay(self, attempt_no: int) -> float:
        return min(self.max_backoff_seconds, self.base_backoff_seconds * (2 ** max(0, attempt_no - 1)))

    def enqueue(
        self,
        platform: str,
        endpoint_url: str,
        payload: Mapping[str, Any] | CardSpec,
        *,
        idempotency_key: str | None = None,
        max_attempts: int | None = None,
        redact_pii: bool = False,
        mask_ips: bool = False,
        now: float | None = None,
    ) -> EnqueueResult:
        norm = normalize_platform(platform)
        clean_url = _validate_endpoint_url(endpoint_url)
        if norm not in self._secrets:
            raise KeyError(f"No signing secret configured for platform {norm!r}")

        if isinstance(payload, (AlertCard, ReportCard, ApprovalCard)):
            target = "feishu" if norm.startswith("feishu") else norm
            body_obj = compile_card(payload, target, redact_pii=False)
        else:
            body_obj = dict(payload)

        redaction_counts: dict[str, int] = {}
        if redact_pii:
            body_obj, redaction_counts = scrub_payload(body_obj, mask_ips=mask_ips)

        canonical = _canonical_json(body_obj)
        key = idempotency_key or hashlib.sha256(
            f"{norm}|{clean_url}|{canonical}".encode("utf-8")
        ).hexdigest()[:32]
        current = time.time() if now is None else float(now)
        attempts_cap = self.max_attempts if max_attempts is None else int(max_attempts)
        if attempts_cap <= 0:
            raise ValueError("max_attempts must be > 0")

        with self._lock:
            existing = self._conn.execute(
                "SELECT id FROM outbox_messages WHERE idempotency_key = ?",
                (key,),
            ).fetchone()
            if existing is not None:
                return EnqueueResult(int(existing["id"]), key, norm, deduplicated=True)

            cur = self._conn.execute(
                """
                INSERT INTO outbox_messages (
                    idempotency_key, platform, endpoint_url, payload_json,
                    status, attempts, max_attempts, next_attempt_at,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'pending', 0, ?, ?, ?, ?)
                """,
                (key, norm, clean_url, canonical, attempts_cap, current, current, current),
            )
            self._conn.commit()
            return EnqueueResult(int(cur.lastrowid), key, norm, deduplicated=False, redaction_counts=redaction_counts)

    def dispatch_due(self, *, now: float | None = None, limit: int = 50) -> DispatchSummary:
        current = time.time() if now is None else float(now)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM outbox_messages
                WHERE status = 'pending' AND next_attempt_at <= ?
                ORDER BY next_attempt_at ASC, id ASC
                LIMIT ?
                """,
                (current, int(limit)),
            ).fetchall()

        processed = 0
        sent = 0
        retried = 0
        dlq = 0
        skipped_open = 0

        for row in rows:
            record = self._row_to_record(row)
            if not self.circuit_breaker.allow_request(record.platform, now=current):
                skipped_open += 1
                continue

            processed += 1
            secret = self._secrets[record.platform]
            signed = sign_request(record.platform, record.endpoint_url, record.payload, secret)
            t0 = time.perf_counter()
            http_status, body_text = self._transport(signed, self.timeout_seconds)
            latency_ms = (time.perf_counter() - t0) * 1000.0
            result = _evaluate_response(record.platform, http_status, body_text, latency_ms)
            attempt_no = record.attempts + 1

            with self._lock:
                self._conn.execute(
                    """
                    INSERT INTO delivery_attempts (
                        message_id, attempt_no, platform, http_status, ok,
                        latency_ms, error, secret_fingerprint,
                        request_timestamp, request_nonce, attempted_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.id,
                        attempt_no,
                        record.platform,
                        result.http_status,
                        1 if result.ok else 0,
                        round(result.latency_ms, 3),
                        result.error or None,
                        signed.secret_fingerprint,
                        signed.timestamp,
                        signed.nonce,
                        current,
                    ),
                )

                if result.ok:
                    self.circuit_breaker.record_success(record.platform)
                    self._conn.execute(
                        """
                        UPDATE outbox_messages
                        SET status = 'sent', attempts = ?, last_error = NULL,
                            last_http_status = ?, updated_at = ?, sent_at = ?
                        WHERE id = ?
                        """,
                        (attempt_no, result.http_status, current, current, record.id),
                    )
                    sent += 1
                else:
                    if result.counts_for_circuit:
                        self.circuit_breaker.record_failure(record.platform, now=current)
                    should_retry = result.retryable and attempt_no < record.max_attempts
                    if should_retry:
                        delay = self._backoff_delay(attempt_no)
                        self._conn.execute(
                            """
                            UPDATE outbox_messages
                            SET attempts = ?, next_attempt_at = ?,
                                last_error = ?, last_http_status = ?, updated_at = ?
                            WHERE id = ?
                            """,
                            (
                                attempt_no,
                                current + delay,
                                result.error,
                                result.http_status,
                                current,
                                record.id,
                            ),
                        )
                        retried += 1
                    else:
                        self._conn.execute(
                            """
                            UPDATE outbox_messages
                            SET status = 'dlq', attempts = ?,
                                last_error = ?, last_http_status = ?, updated_at = ?
                            WHERE id = ?
                            """,
                            (attempt_no, result.error, result.http_status, current, record.id),
                        )
                        dlq += 1
                self._conn.commit()

        return DispatchSummary(
            processed=processed,
            sent=sent,
            retried=retried,
            dlq=dlq,
            skipped_circuit_open=skipped_open,
            rounds=1,
        )

    def drain(
        self,
        *,
        max_rounds: int = 10,
        sleep_fn: Callable[[float], None] = time.sleep,
        max_sleep_seconds: float = 2.0,
    ) -> DispatchSummary:
        """Repeatedly dispatch due messages, waiting briefly for scheduled retries
        and open-circuit recovery timeouts that fit within `max_sleep_seconds`.
        """
        totals = [0, 0, 0, 0, 0]
        rounds_run = 0
        consecutive_zero_wait_skips = 0
        for _ in range(max_rounds):
            rounds_run += 1
            step = self.dispatch_due()
            totals[0] += step.processed
            totals[1] += step.sent
            totals[2] += step.retried
            totals[3] += step.dlq
            totals[4] += step.skipped_circuit_open

            next_due = self._next_due_delay()
            if next_due is None:
                break
            if step.processed == 0 and step.skipped_circuit_open > 0:
                if next_due > max_sleep_seconds:
                    break
                if next_due == 0.0:
                    consecutive_zero_wait_skips += 1
                    if consecutive_zero_wait_skips >= 2:
                        break
                    continue
            consecutive_zero_wait_skips = 0
            if next_due > 0:
                sleep_fn(min(next_due, max_sleep_seconds))

        return DispatchSummary(
            processed=totals[0],
            sent=totals[1],
            retried=totals[2],
            dlq=totals[3],
            skipped_circuit_open=totals[4],
            rounds=rounds_run,
        )

    def _next_due_delay(self, *, now: float | None = None) -> float | None:
        current = time.time() if now is None else float(now)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT platform, MIN(next_attempt_at) AS next_ts
                FROM outbox_messages
                WHERE status = 'pending'
                GROUP BY platform
                """
            ).fetchall()
        if not rows:
            return None
        snapshots = self.circuit_breaker.snapshot()
        best_ts: float | None = None
        for row in rows:
            plat = str(row["platform"])
            next_ts = float(row["next_ts"])
            snap = snapshots.get(plat)
            if snap is not None and snap.state == "open" and snap.opened_at is not None:
                next_ts = max(next_ts, snap.opened_at + self.circuit_breaker.recovery_timeout)
            if best_ts is None or next_ts < best_ts:
                best_ts = next_ts
        return max(0.0, best_ts - current) if best_ts is not None else None

    def list_messages(
        self,
        *,
        status: str | None = None,
        platform: str | None = None,
        limit: int = 100,
    ) -> list[OutboxRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if platform is not None:
            clauses.append("platform = ?")
            params.append(normalize_platform(platform))
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(int(limit))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM outbox_messages {where} ORDER BY id ASC LIMIT ?",
                params,
            ).fetchall()
            return [self._row_to_record(r) for r in rows]

    def list_dlq(self, *, platform: str | None = None) -> list[OutboxRecord]:
        return self.list_messages(status="dlq", platform=platform)

    def replay_dlq(
        self,
        idempotency_key: str | None = None,
        *,
        row_id: int | None = None,
        platform: str | None = None,
        reset_attempts: bool = True,
        reset_circuit: bool = False,
        now: float | None = None,
    ) -> int:
        current = time.time() if now is None else float(now)
        clauses = ["status = 'dlq'"]
        params: list[Any] = []
        if idempotency_key is not None:
            clauses.append("idempotency_key = ?")
            params.append(idempotency_key)
        if row_id is not None:
            clauses.append("id = ?")
            params.append(int(row_id))
        if platform is not None:
            norm = normalize_platform(platform)
            clauses.append("platform = ?")
            params.append(norm)
        where = " AND ".join(clauses)

        with self._lock:
            target_platforms = [
                str(r["platform"])
                for r in self._conn.execute(
                    f"SELECT DISTINCT platform FROM outbox_messages WHERE {where}",
                    params,
                ).fetchall()
            ]
            set_attempts = "attempts = 0," if reset_attempts else ""
            cur = self._conn.execute(
                f"""
                UPDATE outbox_messages
                SET status = 'pending', {set_attempts} next_attempt_at = ?, updated_at = ?
                WHERE {where}
                """,
                [current, current, *params],
            )
            self._conn.commit()
            replayed = int(cur.rowcount)

        if reset_circuit:
            if platform is not None:
                self.circuit_breaker.reset(normalize_platform(platform))
            else:
                for plat in target_platforms:
                    self.circuit_breaker.reset(plat)
        return replayed

    def list_attempts(self, *, message_id: int | None = None, limit: int = 100) -> list[dict[str, Any]]:
        params: list[Any] = []
        where = ""
        if message_id is not None:
            where = "WHERE message_id = ?"
            params.append(int(message_id))
        params.append(int(limit))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM delivery_attempts {where} ORDER BY id ASC LIMIT ?",
                params,
            ).fetchall()
            return [dict(row) for row in rows]

    def stats(self) -> dict[str, Any]:
        with self._lock:
            status_rows = self._conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM outbox_messages GROUP BY status"
            ).fetchall()
            platform_rows = self._conn.execute(
                "SELECT platform, status, COUNT(*) AS cnt FROM outbox_messages GROUP BY platform, status"
            ).fetchall()
            attempt_count = int(
                self._conn.execute("SELECT COUNT(*) AS cnt FROM delivery_attempts").fetchone()["cnt"]
            )
        by_status = {"pending": 0, "sent": 0, "dlq": 0}
        for row in status_rows:
            by_status[str(row["status"])] = int(row["cnt"])
        by_platform: dict[str, dict[str, int]] = {}
        for row in platform_rows:
            plat = str(row["platform"])
            by_platform.setdefault(plat, {"pending": 0, "sent": 0, "dlq": 0})
            by_platform[plat][str(row["status"])] = int(row["cnt"])
        return {
            "journal_mode": self.journal_mode(),
            "by_status": by_status,
            "by_platform": by_platform,
            "total_attempts": attempt_count,
            "circuit_breakers": {k: v.to_dict() for k, v in self.circuit_breaker.snapshot().items()},
        }


class FlakyMultiPlatformMock:
    """Live localhost loopback HTTP receiver simulating Feishu/DingTalk/WeCom.

    Verifies exact signatures, timestamp skew, and nonce replay on every route
    while supporting deterministic fault injection (`fail_next`, `set_always_fail`).
    """

    ROUTES: dict[str, str] = {
        "/webhook/feishu": "feishu-bot",
        "/webhook/feishu/bot": "feishu-bot",
        "/webhook/feishu/event": "feishu-event",
        "/webhook/dingtalk": "dingtalk",
        "/webhook/wecom": "wecom",
    }

    def __init__(
        self,
        secrets: Mapping[str, str] | None = None,
        *,
        max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS,
        replay_ttl_seconds: float = DEFAULT_REPLAY_TTL_SECONDS,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        default_secrets = {
            "feishu-bot": "demo-feishu-bot-signing-key",
            "feishu-event": "demo-feishu-event-encrypt-key",
            "dingtalk": "demo-dingtalk-signing-key",
            "wecom": "demo-wecom-hmac-signing-key",
        }
        if secrets:
            for k, v in secrets.items():
                default_secrets[normalize_platform(k)] = str(v)
        self.secrets = default_secrets
        self.max_skew_seconds = int(max_skew_seconds)
        self.replay_cache = ReplayWindowCache(ttl_seconds=replay_ttl_seconds)
        self._host = host
        self._port = port
        self._lock = threading.Lock()
        self._fault_countdown: dict[str, list[tuple[int, dict[str, Any]]]] = {}
        self._always_fail: dict[str, tuple[int, dict[str, Any]]] = {}
        self._accepted: list[dict[str, Any]] = []
        self._rejected: list[dict[str, Any]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def _build_handler(self) -> type[BaseHTTPRequestHandler]:
        mock = self

        class MockWebhookHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, status: int, body: Mapping[str, Any]) -> None:
                raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:  # noqa: N802
                parsed = urlsplit(self.path)
                platform = mock.ROUTES.get(parsed.path)
                if platform is None:
                    self._send_json(404, {"error": "unknown_route", "path": parsed.path})
                    return

                content_len = int(self.headers.get("Content-Length", "0") or "0")
                raw_body = self.rfile.read(content_len) if content_len > 0 else b""

                fault = mock._pop_fault(platform)
                if fault is not None:
                    status, body = fault
                    mock._record_rejected(platform, parsed.path, f"injected_fault_{status}", status)
                    self._send_json(status, body)
                    return

                query_params = dict(parse_qsl(parsed.query, keep_blank_values=True))
                # Preserve exact raw `sign` query parameter for DingTalk wire-format compare.
                if platform == "dingtalk" and parsed.query:
                    for part in parsed.query.split("&"):
                        if part.startswith("sign="):
                            query_params["sign"] = part[len("sign="):]
                            break

                headers_dict = {k: v for k, v in self.headers.items()}
                result = verify_request(
                    platform,
                    headers_dict,
                    raw_body,
                    mock.secrets[platform],
                    query_params=query_params,
                    raw_url_encoded=True,
                    max_skew_seconds=mock.max_skew_seconds,
                    replay_cache=mock.replay_cache,
                )
                if not result.ok:
                    http_status = 400 if result.reason == "invalid_json" else 403
                    mock._record_rejected(platform, parsed.path, result.reason, http_status)
                    if platform.startswith("feishu"):
                        self._send_json(http_status, {"code": 19021, "msg": result.reason})
                    else:
                        errcode = 310000 if platform == "dingtalk" else 40001
                        self._send_json(http_status, {"errcode": errcode, "errmsg": result.reason})
                    return

                try:
                    payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                except (UnicodeDecodeError, json.JSONDecodeError):
                    mock._record_rejected(platform, parsed.path, "invalid_json", 400)
                    self._send_json(400, {"error": "invalid_json"})
                    return

                mock._record_accepted(
                    {
                        "platform": platform,
                        "path": parsed.path,
                        "timestamp": result.timestamp,
                        "nonce": result.nonce,
                        "payload": payload,
                        "received_at": time.time(),
                    }
                )
                if platform.startswith("feishu"):
                    self._send_json(200, {"code": 0, "msg": "ok", "platform": platform})
                else:
                    self._send_json(200, {"errcode": 0, "errmsg": "ok", "platform": platform})

        return MockWebhookHandler

    def _pop_fault(self, platform: str) -> tuple[int, dict[str, Any]] | None:
        with self._lock:
            if platform in self._always_fail:
                return self._always_fail[platform]
            queue = self._fault_countdown.get(platform)
            if queue:
                item = queue.pop(0)
                if not queue:
                    self._fault_countdown.pop(platform, None)
                return item
            return None

    def _record_accepted(self, event: dict[str, Any]) -> None:
        with self._lock:
            self._accepted.append(event)

    def _record_rejected(self, platform: str, path: str, reason: str, status: int) -> None:
        with self._lock:
            self._rejected.append(
                {
                    "platform": platform,
                    "path": path,
                    "reason": reason,
                    "status": status,
                    "received_at": time.time(),
                }
            )

    def fail_next(
        self,
        platform: str,
        count: int = 1,
        *,
        status: int = 503,
        body: Mapping[str, Any] | None = None,
    ) -> None:
        norm = normalize_platform(platform)
        payload = dict(body) if body is not None else {"error": "simulated_outage", "status": status}
        with self._lock:
            queue = self._fault_countdown.setdefault(norm, [])
            for _ in range(int(count)):
                queue.append((int(status), payload))

    def set_always_fail(
        self,
        platform: str,
        enabled: bool,
        *,
        status: int = 503,
        body: Mapping[str, Any] | None = None,
    ) -> None:
        norm = normalize_platform(platform)
        with self._lock:
            if enabled:
                payload = dict(body) if body is not None else {"error": "persistent_outage", "status": status}
                self._always_fail[norm] = (int(status), payload)
            else:
                self._always_fail.pop(norm, None)

    @property
    def base_url(self) -> str:
        if self._server is None:
            raise RuntimeError("FlakyMultiPlatformMock is not started")
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def url_for(self, platform: str) -> str:
        norm = normalize_platform(platform)
        mapping = {
            "feishu-bot": "/webhook/feishu/bot",
            "feishu-event": "/webhook/feishu/event",
            "dingtalk": "/webhook/dingtalk",
            "wecom": "/webhook/wecom",
        }
        return f"{self.base_url}{mapping[norm]}"

    def accepted_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._accepted)

    def rejected_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._rejected)

    def start(self) -> "FlakyMultiPlatformMock":
        if self._server is not None:
            return self
        self._server = ThreadingHTTPServer((self._host, self._port), self._build_handler())
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        server = self._server
        thread = self._thread
        self._server = None
        self._thread = None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=5.0)

    def __enter__(self) -> "FlakyMultiPlatformMock":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()
