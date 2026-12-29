"""Lightweight in-memory sliding-window rate limiter.

Suitable for single-worker deployments and classroom/school pilots.
For multi-worker production deployments, replace with a shared Redis store.
"""
import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request, status


class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(bucket[0] + self.window_seconds - now))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many requests. Please try again later.",
                    headers={"Retry-After": str(retry_after)},
                )
            bucket.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


login_rate_limiter = SlidingWindowRateLimiter(max_requests=10, window_seconds=60)
inquiry_rate_limiter = SlidingWindowRateLimiter(max_requests=30, window_seconds=60)


class LoginLockoutTracker:
    """Per-username cooldown after consecutive failed login attempts."""

    def __init__(self, max_failures: int = 5, lockout_seconds: int = 60) -> None:
        self.max_failures = max_failures
        self.lockout_seconds = lockout_seconds
        self._failures: dict[str, int] = defaultdict(int)
        self._locked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    def check(self, username: str) -> None:
        now = time.monotonic()
        with self._lock:
            until = self._locked_until.get(username, 0.0)
            if until > now:
                retry_after = max(1, int(until - now))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Account temporarily locked due to repeated failed logins.",
                    headers={"Retry-After": str(retry_after)},
                )
            if username in self._locked_until:
                del self._locked_until[username]
                self._failures[username] = 0

    def record_failure(self, username: str) -> None:
        with self._lock:
            self._failures[username] += 1
            if self._failures[username] >= self.max_failures:
                self._locked_until[username] = time.monotonic() + self.lockout_seconds

    def record_success(self, username: str) -> None:
        with self._lock:
            self._failures.pop(username, None)
            self._locked_until.pop(username, None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()
            self._locked_until.clear()


login_lockout = LoginLockoutTracker(max_failures=5, lockout_seconds=60)

# Failed HTTP Basic attempts (staff endpoints, curl, scripts). Only failures
# consume quota, so an office queue that polls every few seconds is never
# throttled while username spraying from one address is cut off quickly.
auth_failure_limiter = SlidingWindowRateLimiter(max_requests=10, window_seconds=60)


def client_ip(request: Request) -> str:
    from core.config import settings

    if settings.TRUST_PROXY_HEADERS:
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"
