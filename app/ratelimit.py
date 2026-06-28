import time
from collections import defaultdict
from fastapi import Request, HTTPException


class RateLimiter:
    """Simple in-memory per-IP rate limiter. Not for distributed use."""

    def __init__(self, max_requests: int, window_seconds: int):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._requests: dict[str, list[float]] = defaultdict(list)

    def reset(self):
        self._requests.clear()

    async def __call__(self, request: Request):
        forwarded = request.headers.get("X-Forwarded-For", "")
        ip = forwarded.split(",")[0].strip() if forwarded else (request.client.host if request.client else "unknown")
        now = time.time()
        cutoff = now - self.window_seconds
        timestamps = self._requests[ip]
        self._requests[ip] = [t for t in timestamps if t > cutoff]
        if len(self._requests[ip]) >= self.max_requests:
            raise HTTPException(status_code=429, detail="Too many requests. Please slow down.")
        self._requests[ip].append(now)
