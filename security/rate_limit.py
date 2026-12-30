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
    """Per-(username, source IP) cooldown after consecutive failed logins.

    Keying only on username lets one attacker lock every staff account out for
    everyone by sending five bad passwords; including the client address keeps
    the cooldown a per-source defence without denying service to legitimate
    users on other networks. Call ``reset_success`` to clear a user's failures
    across all sources once they authenticate successfully.
    """

    def __init__(self, max_failures: int = 5, lockout_seconds: int = 60) -> None:
        self.max_failures = max_failures
        self.lockout_seconds = lockout_seconds
        self._failures: dict[str, int] = defaultdict(int)
        self._locked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _key(username: str, source: str) -> str:
        return f"{source}|{username}"

    def check(self, username: str, source: str = "local") -> None:
        key = self._key(username, source)
        now = time.monotonic()
        with self._lock:
            until = self._locked_until.get(key, 0.0)
            if until > now:
                retry_after = max(1, int(until - now))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Account temporarily locked due to repeated failed logins.",
                    headers={"Retry-After": str(retry_after)},
                )
            if key in self._locked_until:
                del self._locked_until[key]
                self._failures[key] = 0

    def record_failure(self, username: str, source: str = "local") -> None:
        key = self._key(username, source)
        with self._lock:
            self._failures[key] += 1
            if self._failures[key] >= self.max_failures:
                self._locked_until[key] = time.monotonic() + self.lockout_seconds

    def record_success(self, username: str, source: str | None = None) -> None:
        with self._lock:
            for key in list(self._locked_until):
                if key == self._key(username, source) or (source is None and key.endswith(f"|{username}")):
                    self._locked_until.pop(key, None)
            for key in list(self._failures):
                if key == self._key(username, source) or (source is None and key.endswith(f"|{username}")):
                    self._failures.pop(key, None)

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
