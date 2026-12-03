"""Production guardrails: per-user sliding-window rate limiting and media/text caps."""

import math
import time
import io
import wave
from collections import deque
from collections.abc import Callable


class RateLimitResult:
    __slots__ = ("allowed", "retry_after_seconds", "remaining")

    def __init__(self, allowed: bool, retry_after_seconds: int = 0, remaining: int = 0) -> None:
        self.allowed = allowed
        self.retry_after_seconds = retry_after_seconds
        self.remaining = remaining


class SlidingWindowRateLimiter:
    """In-memory per-user sliding-window rate limiter with stale-key cleanup."""

    def __init__(
        self,
        max_requests: int = 5,
        window_seconds: int = 60,
        clock: Callable[[], float] = time.monotonic,
        max_tracked_users: int = 10_000,
    ) -> None:
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(1, window_seconds)
        self._clock = clock
        self._max_tracked_users = max_tracked_users
        self._buckets: dict[int, deque[float]] = {}

    def _evict_expired(self, bucket: deque[float], now: float) -> None:
        cutoff = now - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def _cleanup_if_needed(self, now: float) -> None:
        if len(self._buckets) < self._max_tracked_users:
            return
        stale_users = []
        cutoff = now - self.window_seconds
        for uid, bucket in self._buckets.items():
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if not bucket:
                stale_users.append(uid)
        for uid in stale_users:
            del self._buckets[uid]

    def check(self, user_id: int) -> RateLimitResult:
        """Records a request if allowed; otherwise returns retry_after_seconds."""
        now = self._clock()
        self._cleanup_if_needed(now)

        bucket = self._buckets.get(user_id)
        if bucket is None:
            bucket = deque()
            self._buckets[user_id] = bucket
        else:
            self._evict_expired(bucket, now)

        if len(bucket) >= self.max_requests:
            oldest = bucket[0]
            retry_after = max(1, math.ceil((oldest + self.window_seconds) - now))
            return RateLimitResult(allowed=False, retry_after_seconds=retry_after, remaining=0)

        bucket.append(now)
        remaining = max(0, self.max_requests - len(bucket))
        return RateLimitResult(allowed=True, retry_after_seconds=0, remaining=remaining)

    def reset(self, user_id: int | None = None) -> None:
        if user_id is None:
            self._buckets.clear()
        else:
            self._buckets.pop(user_id, None)


def validate_text_input(text: str, max_chars: int = 4000) -> str | None:
    """Returns a friendly rejection message if text exceeds max_chars, else None."""
    if len(text) > max_chars:
        return (
            f"⚠️ That message is too long to scan ({len(text):,} characters). "
            f"Please forward or paste a shorter excerpt (up to {max_chars:,} characters)."
        )
    return None


def validate_image_size(file_size_bytes: int | None, max_mb: float = 10.0) -> str | None:
    """Returns a friendly rejection message if an image exceeds max_mb, else None."""
    if file_size_bytes is None:
        return None
    max_bytes = int(max_mb * 1024 * 1024)
    if file_size_bytes > max_bytes:
        size_mb = file_size_bytes / (1024 * 1024)
        return (
            f"⚠️ That image is too large ({size_mb:.1f} MB). "
            f"Please send a standard screenshot under {max_mb:.0f} MB."
        )
    return None


def validate_audio_limits(
    duration_seconds: int | None,
    file_size_bytes: int | None,
    max_duration_seconds: int = 180,
    max_mb: float = 10.0,
) -> str | None:
    """Returns a friendly rejection message if audio exceeds duration or size caps, else None."""
    if duration_seconds is not None and duration_seconds > max_duration_seconds:
        max_mins = max_duration_seconds // 60
        rem_secs = max_duration_seconds % 60
        cap_str = f"{max_mins} min" if rem_secs == 0 else f"{max_mins}m {rem_secs}s"
        return (
            f"⚠️ That audio is too long ({duration_seconds}s). "
            f"Please send a voice note or call clip under {cap_str} ({max_duration_seconds}s)."
        )

    if file_size_bytes is not None:
        max_bytes = int(max_mb * 1024 * 1024)
        if file_size_bytes > max_bytes:
            size_mb = file_size_bytes / (1024 * 1024)
            return (
                f"⚠️ That audio file is too large ({size_mb:.1f} MB). "
                f"Please send an audio clip under {max_mb:.0f} MB."
            )

    return None


def format_rate_limit_message(retry_after_seconds: int, max_requests: int, window_seconds: int) -> str:
    return (
        f"⏳ You have reached the scan limit ({max_requests} scans per {window_seconds}s). "
        f"Please wait {retry_after_seconds} seconds before sending another message."
    )

def get_wav_duration_seconds(audio_bytes: bytes) -> int | None:
    """Reads duration in seconds from WAV bytes without external libraries, or returns None."""
    try:
        with wave.open(io.BytesIO(audio_bytes), "rb") as wav_file:
            frames = wav_file.getnframes()
            rate = wav_file.getframerate()
            if rate > 0:
                return int(frames / rate)
    except Exception:
        return None
    return None